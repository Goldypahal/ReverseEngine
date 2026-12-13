# ReverseScope Operations, Encryption, TLS & Secrets Guide

## 1. Encryption at Rest (NFR-09)
- **Database**: Enable AES-256 disk/volume encryption (e.g., LUKS2 on Ubuntu 22.04+, AWS EBS KMS AES-256) for `pgdata` and `artifacts` Docker volumes.
- **S3-compatible Object Storage**: Enable SSE-S3 or SSE-KMS (`AES256`) on the artifact bucket.

## 2. Encryption in Transit (NFR-09)
- Terminate **TLS 1.2+** (prefer TLS 1.3) in front of the FastAPI (`8000`) and Vite/Nginx (`5173`) services using Caddy, Nginx, or Traefik with valid certificates.
- Set `CORS_ORIGINS` to your exact HTTPS origin(s) and `APP_ENV=prod`.

## 3. Secrets Management (NFR-10)
- Never commit `.env` or API keys. Inject `ANTHROPIC_API_KEY`, `JWT_SECRET` (minimum 32 random bytes), and `DATABASE_URL` via your secrets manager (Vault, AWS Secrets Manager, Docker Secrets).
- `APP_ENV=prod` refuses to start if `JWT_SECRET` is left at its default value.

## 4. Container Sandbox & Docker Socket Mitigation (FR-27, NFR-08)
- The API container (`backend`) **never** mounts `/var/run/docker.sock`.
- Each probe kit (`kits/file_format`, `kits/web_api`) runs as non-root (`1000:1000`), `--read-only`, `--network=none` (for offline kits), `--security-opt seccomp=kits/seccomp-probe.json`, and `--cpus=1.0 --memory=512m`.
- Network-capable probes route exclusively through `ScopeEnforcingProxy` (`SR-02`), which blocks and logs any host outside `Investigation.scope_hosts`.
