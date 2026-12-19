import os
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./data/test_weeks4_5.db"
os.environ["ARTIFACT_DIR"] = "./data/test_weeks4_5_artifacts"
os.environ["KITS_DIR"] = str((Path(__file__).resolve().parents[2] / "kits").resolve())

from app.config import settings  # noqa: E402
from app.db.session import Base, engine  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(autouse=True)
async def setup_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield


@pytest.mark.asyncio
async def test_target_url_oidc_and_prometheus_metrics():
    orig_issuer = settings.oidc_issuer_url
    orig_cid = settings.oidc_client_id
    orig_env = settings.app_env
    try:
        settings.oidc_issuer_url = "https://idp.example.test"
        settings.oidc_client_id = "reversescope-cli"
        settings.app_env = "dev"

        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="http://test") as client:
            # OIDC login URL
            login_res = await client.get("/auth/oidc/login")
            assert login_res.status_code == 200
            assert "idp.example.test" in login_res.json()["authorization_url"]

            # OIDC callback creates/logs in user via sso_subject
            cb = await client.post(
                "/auth/oidc/callback",
                json={"subject": "oidc-sub-123", "email": "sso@example.test", "name": "SSO User"},
            )
            assert cb.status_code == 200
            tok = cb.json()["token"]
            h = {"Authorization": f"Bearer {tok}"}

            # Structured target_url auto-classifies web_api and populates scope_hosts
            inv = await client.post(
                "/investigations",
                headers=h,
                json={
                    "title": "Target URL Test",
                    "goal": "Inspect endpoints",
                    "target_url": "https://api.target.local/v1",
                    "permission_accepted": True,
                },
            )
            assert inv.status_code == 200
            assert inv.json()["target_type"] == "web_api"
            detail = (await client.get(f"/investigations/{inv.json()['id']}", headers=h)).json()
            assert detail["target_url"] == "https://api.target.local/v1"
            assert "api.target.local" in detail["scope_hosts"]

            # Prometheus metrics endpoint
            m = await client.get("/metrics")
            assert m.status_code == 200
            assert "reversescope_investigations_total" in m.text
            assert "reversescope_llm_cost_usd_total" in m.text
    finally:
        settings.oidc_issuer_url = orig_issuer
        settings.oidc_client_id = orig_cid
        settings.app_env = orig_env
