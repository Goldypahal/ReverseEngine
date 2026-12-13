# ReverseScope

Human-in-the-Loop Reverse Engineering Co-pilot (v1.0 MVP).

## Architecture

ReverseScope implements the 6-layer architecture from the SRS:
1. **Web UI** (`frontend/`): React + TypeScript + React Flow 3-pane investigation workbench (Activity Feed & Checkpoints, Interactive Investigation Map, Node Detail & Evidence Viewers).
2. **API Server** (`backend/app/api/`): FastAPI REST + WebSocket (`WS /investigations/{id}/stream`) with bearer-token auth, RBAC, steering commands, and audit export.
3. **Agent Engine, Stuck Monitor & Report Generator** (`backend/app/engine/`): Evidence-driven loop (`Observe -> Hypothesize -> Plan -> Approve -> Execute -> Record -> Check`), stuck/drift detection, and Living Spec generation (Markdown / HTML / PDF-ready).
4. **LLM Adapter** (`backend/app/llm/`): Pluggable provider interface (Anthropic Claude default, OpenAI-compatible / local Ollama, and deterministic Mock adapter for offline testing) with token/cost/latency metering and exponential-backoff retries.
5. **Probe Kit SDK & v1.0 Kits** (`kits/` + `backend/app/probes/`): `kit.yaml` manifest loader, JSON Schema validation, local test harness, sandboxed execution, and v1.0 **File Format Kit** & **Web API Kit**.
6. **Storage** (`backend/app/db/`): PostgreSQL 15+ (or SQLite for local dev/tests) for the 11 core entities, append-only SHA-256 hash-chained `Event` audit log, and immutable artifact storage.

## Quick Start (Docker)

```bash
docker compose up --build
```

- Web UI: http://localhost:5173
- API Docs: http://localhost:8000/docs

## Local Development

### Backend
```bash
cd backend
python -m venv .venv
.venv/Scripts/activate  # or source .venv/bin/activate
pip install -e ".[dev]"
uvicorn app.main:app --reload
```

### Frontend
```bash
cd frontend
npm install
npm run dev
```
