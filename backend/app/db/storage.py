import hashlib
import shutil
from pathlib import Path
from fastapi import HTTPException, UploadFile
from app.config import settings

MAX_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024  # 2 GB (FR-01)


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


async def stream_artifact_upload(investigation_id: str, file: UploadFile, max_bytes: int = MAX_UPLOAD_BYTES) -> tuple[str, str, int, bytes]:
    """Stream uploaded file in 1MB chunks to disk while computing SHA-256 and enforcing max_bytes (FR-01, FR-07)."""
    base_dir = Path(settings.artifact_dir) / investigation_id
    base_dir.mkdir(parents=True, exist_ok=True)
    safe_name = Path(file.filename or "upload.bin").name
    tmp_path = base_dir / f".tmp_{safe_name}"
    hasher = hashlib.sha256()
    total = 0
    head_sample = bytearray()

    try:
        with tmp_path.open("wb") as out:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise HTTPException(status_code=413, detail=f"File exceeds max size of {max_bytes} bytes")
                hasher.update(chunk)
                out.write(chunk)
                if len(head_sample) < 262144:
                    head_sample.extend(chunk[: 262144 - len(head_sample)])
        sha = hasher.hexdigest()
        target = base_dir / f"{sha[:12]}_{safe_name}"
        if target.exists():
            tmp_path.unlink(missing_ok=True)
        else:
            tmp_path.rename(target)
        return str(target.resolve()), sha, total, bytes(head_sample)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def store_artifact_bytes(investigation_id: str, filename: str, data: bytes) -> tuple[str, str, int]:
    """Store artifact immutably (local disk or S3-compatible bucket) and return (uri, sha256, size)."""
    sha = compute_sha256(data)
    safe_name = Path(filename).name
    if settings.storage_backend == "s3" and settings.s3_bucket:
        import boto3  # optional runtime dependency for S3 deployments

        client = boto3.client("s3", endpoint_url=settings.s3_endpoint_url or None)
        key = f"{investigation_id}/{sha[:12]}_{safe_name}"
        client.put_object(Bucket=settings.s3_bucket, Key=key, Body=data, ServerSideEncryption="AES256")
        return f"s3://{settings.s3_bucket}/{key}", sha, len(data)

    base_dir = Path(settings.artifact_dir) / investigation_id
    base_dir.mkdir(parents=True, exist_ok=True)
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
