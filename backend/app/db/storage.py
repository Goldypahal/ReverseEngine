import hashlib
import shutil
from pathlib import Path
from app.config import settings


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def store_artifact_bytes(investigation_id: str, filename: str, data: bytes) -> tuple[str, str, int]:
    """Store artifact immutably on local disk (S3-compatible abstraction) and return (uri, sha256, size)."""
    sha = compute_sha256(data)
    base_dir = Path(settings.artifact_dir) / investigation_id
    base_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(filename).name
    target = base_dir / f"{sha[:12]}_{safe_name}"
    if not target.exists():
        target.write_bytes(data)
    return str(target.resolve()), sha, len(data)


def read_artifact_bytes(storage_uri: str) -> bytes:
    return Path(storage_uri).read_bytes()


def delete_investigation_artifacts(investigation_id: str) -> None:
    """Delete all stored artifacts for an investigation (FR-84)."""
    base_dir = Path(settings.artifact_dir) / investigation_id
    if base_dir.exists():
        shutil.rmtree(base_dir, ignore_errors=True)
