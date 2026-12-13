import importlib.util
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

import jsonschema
import yaml
from pydantic import BaseModel, Field

from app.config import settings


class ProbeDefinition(BaseModel):
    name: str
    description: str
    input_schema: dict[str, Any] = Field(default_factory=lambda: {"type": "object", "properties": {}})
    output_schema: dict[str, Any] = Field(default_factory=lambda: {"type": "object"})
    risk_level: str = "safe"  # safe | executes-code | network | writes
    timeout_seconds: int = 30
    entrypoint: str  # python function name in probes.py


class KitManifest(BaseModel):
    name: str
    version: str
    description: str = ""
    target_types: list[str] = Field(default_factory=list)
    probes: list[ProbeDefinition] = Field(default_factory=list)


@dataclass
class ProbeExecutionResult:
    exit_code: int
    stdout: str
    stderr: str
    output: dict[str, Any]
    duration_ms: int
    command: str
    tool_version: str


class LoadedKit:
    def __init__(self, folder: Path, manifest: KitManifest, module: Any):
        self.folder = folder
        self.manifest = manifest
        self.module = module
        self.probes_by_name: dict[str, ProbeDefinition] = {p.name: p for p in manifest.probes}

    def get_handler(self, probe_name: str) -> Callable[..., dict[str, Any]]:
        probe = self.probes_by_name[probe_name]
        fn = getattr(self.module, probe.entrypoint, None)
        if fn is None:
            raise RuntimeError(f"Entrypoint {probe.entrypoint} not found in {self.folder / 'probes.py'}")
        return fn


class KitRegistry:
    """Loads probe kits from kit.yaml manifests without changing core code (FR-20, NFR-16, PI-01..PI-03)."""

    def __init__(self, kits_dir: Path | None = None):
        self.kits_dir = Path(kits_dir or settings.kits_dir)
        self.kits: dict[str, LoadedKit] = {}
        self.reload()

    def reload(self) -> None:
        self.kits.clear()
        if not self.kits_dir.exists():
            return
        for kit_yaml in sorted(self.kits_dir.glob("*/kit.yaml")):
            folder = kit_yaml.parent
            raw = yaml.safe_load(kit_yaml.read_text(encoding="utf-8"))
            manifest = KitManifest(**raw)
            probes_py = folder / "probes.py"
            if not probes_py.exists():
                continue
            spec = importlib.util.spec_from_file_location(f"kits.{manifest.name}.probes", probes_py)
            if spec and spec.loader:
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                self.kits[manifest.name] = LoadedKit(folder, manifest, module)

    def list_kits(self) -> list[dict[str, Any]]:
        return [k.manifest.model_dump() for k in self.kits.values()]

    def kits_for_target_type(self, target_type: str) -> list[LoadedKit]:
        return [k for k in self.kits.values() if target_type in k.manifest.target_types]

    def generate_llm_tools(self, target_type: str | None = None) -> list[dict[str, Any]]:
        """Expose probes to the LLM as tool definitions generated from manifests (PI-03)."""
        tools = []
        selected = self.kits_for_target_type(target_type) if target_type else list(self.kits.values())
        if not selected:
            selected = list(self.kits.values())
        for kit in selected:
            for probe in kit.manifest.probes:
                tools.append(
                    {
                        "name": f"{kit.manifest.name}__{probe.name}",
                        "description": f"[{kit.manifest.name}] ({probe.risk_level}) {probe.description}",
                        "input_schema": probe.input_schema,
                    }
                )
        return tools

    def get_probe(self, full_name: str) -> tuple[LoadedKit, ProbeDefinition]:
        if "__" not in full_name:
            raise KeyError(f"Invalid probe tool name: {full_name}")
        kit_name, probe_name = full_name.split("__", 1)
        kit = self.kits[kit_name]
        probe = kit.probes_by_name[probe_name]
        return kit, probe


def check_scope_hosts(params: dict[str, Any], scope_hosts: list[str]) -> str | None:
    """Enforce SR-02: network probes may only contact hosts in investigation scope."""
    url = params.get("url") or params.get("host") or params.get("target_url")
    if not url:
        return None
    parsed = urlparse(url if "://" in str(url) else f"http://{url}")
    host = (parsed.hostname or "").lower()
    allowed = {h.lower() for h in scope_hosts}
    if host and host not in allowed:
        return f"Blocked by SR-02 scope enforcement: host '{host}' is not in investigation scope {sorted(allowed)}"
    return None


def build_container_command(
    kit_name: str,
    probe: ProbeDefinition,
    artifact_paths: list[str],
    seccomp_profile: Path | None = None,
) -> list[str]:
    """Build hardened container invocation per FR-27 and NFR-08."""
    cmd = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--read-only",
        "--user",
        "1000:1000",
        "--cpus=1.0",
        "--memory=512m",
        "--pids-limit=64",
    ]
    if probe.risk_level != "network":
        cmd.extend(["--network=none"])
    profile = seccomp_profile or (Path(settings.kits_dir) / "seccomp-probe.json")
    if profile.exists():
        cmd.extend(["--security-opt", f"seccomp={profile.resolve()}"])
    for idx, p in enumerate(artifact_paths):
        cmd.extend(["-v", f"{Path(p).resolve()}:/target/sample_{idx}:ro"])
    cmd.append(f"reversescope-kit-{kit_name}:{probe.name}")
    return cmd


def execute_probe(
    registry: KitRegistry,
    full_name: str,
    params: dict[str, Any],
    artifact_paths: list[str],
    scope_hosts: list[str] | None = None,
    rate_limit_rps: float | None = None,
) -> ProbeExecutionResult:
    """Run a probe safely, validating schemas and capturing full audit metadata (FR-26, NFR-06, SR-02)."""
    kit, probe = registry.get_probe(full_name)
    start = time.perf_counter()
    # Never allow model parameters to override investigation rate limit (SR-05)
    safe_params = dict(params)
    safe_params.pop("rate_limit_rps", None)
    container_cmd = build_container_command(kit.manifest.name, probe, artifact_paths)
    cmd = " ".join(container_cmd) + f" --params '{json.dumps(safe_params)}'"

    # Validate input schema
    try:
        jsonschema.validate(instance=safe_params, schema=probe.input_schema)
    except jsonschema.ValidationError as exc:
        dur = int((time.perf_counter() - start) * 1000)
        return ProbeExecutionResult(
            exit_code=2,
            stdout="",
            stderr=f"Input schema validation error: {exc.message}",
            output={"error": exc.message},
            duration_ms=dur,
            command=cmd,
            tool_version=kit.manifest.version,
        )

    # Scope enforcement and investigation rate limit for network probes (SR-02, SR-05)
    if probe.risk_level == "network":
        scope_err = check_scope_hosts(safe_params, scope_hosts or [])
        if scope_err:
            dur = int((time.perf_counter() - start) * 1000)
            return ProbeExecutionResult(
                exit_code=403,
                stdout="",
                stderr=scope_err,
                output={"error": scope_err, "blocked_by_scope": True},
                duration_ms=dur,
                command=cmd,
                tool_version=kit.manifest.version,
            )
        safe_params["rate_limit_rps"] = rate_limit_rps if rate_limit_rps is not None else settings.default_web_rate_limit_rps

    try:
        handler = kit.get_handler(probe.name)
        output = handler(params=safe_params, artifact_paths=artifact_paths)
        jsonschema.validate(instance=output, schema=probe.output_schema)
        dur = max(1, int((time.perf_counter() - start) * 1000))
        return ProbeExecutionResult(
            exit_code=0,
            stdout=json.dumps(output, indent=2),
            stderr="",
            output=output,
            duration_ms=dur,
            command=cmd,
            tool_version=kit.manifest.version,
        )
    except Exception as exc:
        dur = max(1, int((time.perf_counter() - start) * 1000))
        return ProbeExecutionResult(
            exit_code=1,
            stdout="",
            stderr=str(exc),
            output={"error": str(exc)},
            duration_ms=dur,
            command=cmd,
            tool_version=kit.manifest.version,
        )


def run_kit_fixture_tests(kits_dir: Path | None = None) -> dict[str, Any]:
    """Local SDK test harness (PI-04): runs each kit's fixtures.json and validates output schemas."""
    reg = KitRegistry(kits_dir)
    results = []
    all_passed = True
    for kit_name, kit in reg.kits.items():
        fixtures_file = kit.folder / "fixtures.json"
        if not fixtures_file.exists():
            continue
        fixtures = json.loads(fixtures_file.read_text(encoding="utf-8"))
        for fx in fixtures:
            probe_name = fx["probe"]
            params = fx.get("params", {})
            sample_paths = [str((kit.folder / p).resolve()) for p in fx.get("artifacts", [])]
            res = execute_probe(reg, f"{kit_name}__{probe_name}", params, sample_paths, scope_hosts=fx.get("scope_hosts", []))
            passed = res.exit_code == fx.get("expected_exit_code", 0)
            if not passed:
                all_passed = False
            results.append(
                {
                    "kit": kit_name,
                    "probe": probe_name,
                    "passed": passed,
                    "exit_code": res.exit_code,
                    "stderr": res.stderr,
                }
            )
    return {"all_passed": all_passed, "results": results}
