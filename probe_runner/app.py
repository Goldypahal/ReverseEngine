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


class ProbeJobRequest(BaseModel):
    kit: str
    entrypoint: str
    params: dict[str, Any] = Field(default_factory=dict)
    artifact_paths: list[str] = Field(default_factory=list)
    timeout_seconds: int = 30


@app.get("/health")
def health():
    return {"status": "ok"}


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
    try:
        proc = subprocess.run(
            [sys.executable, str(entrypoint_script)],
            input=payload,
            text=True,
            capture_output=True,
            timeout=req.timeout_seconds,
            env=clean_env,
            cwd=str(kit_dir),
        )
        dur = max(1, int((time.perf_counter() - start) * 1000))
        return {
            "exit_code": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "duration_ms": dur,
        }
    except subprocess.TimeoutExpired:
        dur = max(1, int((time.perf_counter() - start) * 1000))
        return {
            "exit_code": 124,
            "stdout": "",
            "stderr": f"Probe timed out after {req.timeout_seconds}s",
            "duration_ms": dur,
        }
