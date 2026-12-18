# ReverseScope Operations, Encryption, TLS & Secrets Guide

## 1. Encryption at Rest (NFR-09)
- **Database**: Enable AES-256 disk/volume encryption (e.g., LUKS2 on Ubuntu 22.04+, AWS EBS KMS AES-256) for `pgdata` and `artifacts` Docker volumes.
- **S3-compatible Object Storage**: Enable SSE-S3 or SSE-KMS (`AES256`) on the artifact bucket.

## 2. Encryption in Transit (NFR-09)
- Terminate **TLS 1.2+** (prefer TLS 1.3) in front of the FastAPI (`8000`) and Vite/Nginx (`5173`) services using Caddy, Nginx, or Traefik with valid certificates.
- Set `CORS_ORIGINS` to your exact HTTPS origin(s) and `APP_ENV=prod`.

## 3. Secrets Management (NFR-10)
- Never commit `.env` or API keys. Inject `ANTHROPIC_API_KEY`, `NVIDIA_API_KEY`, `JWT_SECRET` (minimum 32 random bytes), and `DATABASE_URL` via your secrets manager (Vault, AWS Secrets Manager, Docker Secrets).
- `APP_ENV=prod` refuses to start if `JWT_SECRET` is left at its default value.

## 4. Isolated Probe Execution & Scope Enforcement (FR-27, NFR-08, SR-02)
- The API container (`backend`) **never** mounts `/var/run/docker.sock` and never imports/executes kit code in-process.
- In Docker Compose, `backend` delegates probe execution over HTTP to the separate `probe-runner` container (`read_only: true`, `no-new-privileges:true`, `mem_limit: 512m`, `cpus: 1.0`, `kits` & `artifacts` mounted `:ro`, and zero API secrets in its environment).
- In local/test mode without `PROBE_RUNNER_URL`, `execute_probe` spawns an isolated OS subprocess with API secret environment variables stripped and `timeout_seconds` enforced.
- Network probes validate target URLs through `ScopeEnforcingProxy` (blocking out-of-scope hosts, private/loopback IPs, and off-scope redirects). For full kernel-level network egress blocking in production, pair `probe-runner` with an egress firewall / gVisor runtime.
