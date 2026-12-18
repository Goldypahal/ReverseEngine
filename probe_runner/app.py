import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel, Field

app = FastAPI(title="ReverseScope Isolated Probe Runner", version="0.1.0")
KITS_DIR = Path(os.environ.get("KITS_DIR", "/app/kits"))
RUNNER_MODE = os.environ.get("RUNNER_MODE", "subprocess")  # subprocess | docker
ACTIVE_PROCS: dict[str, subprocess.Popen] = {}


class ProbeJobRequest(BaseModel):
    job_id: str | None = None
    kit: str
    entrypoint: str
    params: dict[str, Any] = Field(default_factory=dict)
    artifact_paths: list[str] = Field(default_factory=list)
    risk_level: str = "safe"
    timeout_seconds: int = 30


@app.get("/health")
def health():
    return {"status": "ok", "mode": RUNNER_MODE}


@app.post("/cancel/{job_id}")
def cancel_probe_job(job_id: str):
    proc = ACTIVE_PROCS.get(job_id)
    if proc and proc.poll() is None:
        proc.terminate()
        return {"cancelled": True, "job_id": job_id}
    return {"cancelled": False, "job_id": job_id}


@app.post("/run")
def run_probe_job(req: ProbeJobRequest):
    kit_dir = KITS_DIR / req.kit
    entrypoint_script = KITS_DIR / "runner_entrypoint.py"
    if not kit_dir.exists() or not entrypoint_script.exists():
        return {"exit_code": 1, "stdout": "", "stderr": f"Kit '{req.kit}' not found", "duration_ms": 0}

    clean_env = {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "PYTHONPATH": str(kit_dir),
        "PYTHONNOUSERSITE": "1",
    }
    payload = json.dumps(
        {
            "entrypoint": req.entrypoint,
            "params": req.params,
            "artifact_paths": req.artifact_paths,
        }
    )
    start = time.perf_counter()
    if RUNNER_MODE == "docker":
        cmd = [
            "docker", "run", "--rm", "-i", "--read-only",
            "--user", "1000:1000", "--cpus=1.0", "--memory=512m", "--pids-limit=64",
        ]
        if req.risk_level != "network":
            cmd.append("--network=none")
        seccomp = KITS_DIR / "seccomp-probe.json"
        if seccomp.exists():
            cmd.extend(["--security-opt", f"seccomp={seccomp.resolve()}"])
        for idx, p in enumerate(req.artifact_paths):
            cmd.extend(["-v", f"{Path(p).resolve()}:/target/sample_{idx}:ro"])
        cmd.append(f"reversescope-kit-{req.kit}:latest")
        cwd = str(KITS_DIR)
    else:
        cmd = [sys.executable, str(entrypoint_script)]
        cwd = str(kit_dir)

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=clean_env,
        cwd=cwd,
    )
    if req.job_id:
        ACTIVE_PROCS[req.job_id] = proc
    try:
        stdout, stderr = proc.communicate(input=payload, timeout=req.timeout_seconds)
        dur = max(1, int((time.perf_counter() - start) * 1000))
        return {"exit_code": proc.returncode, "stdout": stdout, "stderr": stderr, "duration_ms": dur}
    except subprocess.TimeoutExpired:
        proc.kill()
        dur = max(1, int((time.perf_counter() - start) * 1000))
        return {"exit_code": 124, "stdout": "", "stderr": f"Probe timed out after {req.timeout_seconds}s", "duration_ms": dur}
    finally:
        if req.job_id:
            ACTIVE_PROCS.pop(req.job_id, None)
