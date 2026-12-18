import os
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./data/test_final.db"
os.environ["ARTIFACT_DIR"] = "./data/test_final_artifacts"
os.environ["KITS_DIR"] = str((Path(__file__).resolve().parents[2] / "kits").resolve())

from app.db.session import Base, engine  # noqa: E402
from app.engine.notifications import send_checkpoint_notification  # noqa: E402
from app.engine.safety import scan_and_redact_pii  # noqa: E402
from app.engine.spec_generator import render_minimal_pdf  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(autouse=True)
async def setup_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield


def test_multipage_pdf_and_pii_redaction():
    long_md = "\n".join(f"Line {i}: email user{i}@example.com secret nvapi-1234567890abcdef1234" for i in range(110))
    redacted, pii = scan_and_redact_pii(long_md, redact=True)
    assert "email" in pii and "api_key" in pii
    assert "user0@example.com" not in redacted
    assert "[REDACTED:EMAIL]" in redacted

    pdf_bytes = render_minimal_pdf(redacted)
    assert pdf_bytes.startswith(b"%PDF-1.4")
    assert b"/Count 3" in pdf_bytes


@pytest.mark.asyncio
async def test_edit_hypothesis_rerun_probe_and_pii_flag_and_notifications():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        tok = (await client.post("/auth/register", json={"email": "fin@x.com", "name": "Fin", "password": "pw"})).json()["token"]
        h = {"Authorization": f"Bearer {tok}"}
        inv_id = (
            await client.post(
                "/investigations",
                headers=h,
                json={"title": "Final", "goal": "Inspect", "autonomy_level": "auto", "permission_accepted": True},
            )
        ).json()["id"]

        # Upload artifact containing PII -> pii_detected event logged
        await client.post(
            f"/investigations/{inv_id}/artifacts",
            headers=h,
            files={"file": ("pii.txt", b"contact admin@corp.example SSN 123-45-6789", "text/plain")},
        )
        ev = (await client.get(f"/investigations/{inv_id}/events", headers=h)).text
        assert "pii_detected" in ev

        await client.post(f"/investigations/{inv_id}/start?sync_steps=2", headers=h)
        g = (await client.get(f"/investigations/{inv_id}/graph", headers=h)).json()
        hyp = next(n for n in g["nodes"] if n["type"] == "hypothesis")
        probe = next(n for n in g["nodes"] if n["type"] == "probe")

        # FR-47 Edit Hypothesis
        ed = await client.patch(f"/nodes/{hyp['id']}", headers=h, json={"title": "Edited Hyp", "body": "New rationale"})
        assert ed.status_code == 200
        assert ed.json()["title"] == "Edited Hyp"

        # Re-run Probe
        rr = await client.post(f"/nodes/{probe['id']}/rerun", headers=h)
        assert rr.status_code == 200
        assert rr.json()["rerun"] is True

        # Spec export with redact=true
        sp = await client.get(f"/investigations/{inv_id}/spec?format=md&redact=true", headers=h)
        assert sp.status_code == 200

    # FR-53 notification
    with patch("app.engine.notifications.ws_manager.broadcast", new=AsyncMock()) as bmock:
        notif = await send_checkpoint_notification(inv_id, "stuck", "Help needed")
        assert notif["in_app_sent"] is True
        bmock.assert_awaited_once()
