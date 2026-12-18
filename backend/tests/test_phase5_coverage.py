import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./data/test_phase5.db"
os.environ["ARTIFACT_DIR"] = "./data/test_phase5_artifacts"
os.environ["KITS_DIR"] = str((Path(__file__).resolve().parents[2] / "kits").resolve())

from app.api.auth import hash_password, verify_password  # noqa: E402
from app.db.models import User  # noqa: E402
from app.db.session import Base, async_session_factory, engine  # noqa: E402
from app.engine.stuck_monitor import evaluate_stuck_triggers  # noqa: E402
from app.engine.ws_manager import ConnectionManager  # noqa: E402
from app.llm.adapter import ClaudeAdapter  # noqa: E402
from app.main import app, configure_structured_logging  # noqa: E402


@pytest.fixture(autouse=True)
async def setup_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield


@pytest.mark.asyncio
async def test_auth_login_reviewer_and_endpoints():
    configure_structured_logging()
    assert verify_password("pw", hash_password("pw")) is True
    assert verify_password("wrong", hash_password("pw")) is False
    assert verify_password("pw", None) is False

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        assert (await client.get("/health")).status_code == 200

        reg = await client.post("/auth/register", json={"email": "owner@x.com", "name": "Owner", "password": "secret"})
        assert reg.status_code == 200
        tok = reg.json()["token"]
        h = {"Authorization": f"Bearer {tok}"}

        # Login ok & bad
        lg = await client.post("/auth/login", json={"email": "owner@x.com", "password": "secret"})
        assert lg.status_code == 200
        lg_bad = await client.post("/auth/login", json={"email": "owner@x.com", "password": "nope"})
        assert lg_bad.status_code == 401

        # Invalid bearer
        assert (await client.get("/investigations", headers={"Authorization": "Bearer bad.tok"})).status_code == 401

        # Kits & list
        assert (await client.get("/kits", headers=h)).status_code == 200
        assert (await client.post("/kits/test", headers=h)).status_code == 200

        inv = await client.post("/investigations", headers=h, json={"title": "Ops", "goal": "Inspect", "permission_accepted": True})
        inv_id = inv.json()["id"]
        assert (await client.get("/investigations", headers=h)).status_code == 200
        assert (await client.get(f"/investigations/{inv_id}", headers=h)).status_code == 200
        assert (await client.post(f"/investigations/{inv_id}/pause", headers=h)).status_code == 200
        assert (await client.post(f"/investigations/{inv_id}/resume", headers=h)).status_code == 200
        assert (await client.post(f"/investigations/{inv_id}/stop", headers=h)).status_code == 200

        # Reviewer role: blocked until explicitly shared, then can read & comment, cannot create or pause
        async with async_session_factory() as db:
            rev = User(email="rev@x.com", name="Rev", role="Reviewer", password_hash=hash_password("pw"))
            db.add(rev)
            await db.commit()
        rev_tok = (await client.post("/auth/login", json={"email": "rev@x.com", "password": "pw"})).json()["token"]
        rh = {"Authorization": f"Bearer {rev_tok}"}
        assert (await client.get(f"/investigations/{inv_id}", headers=rh)).status_code == 403
        assert (await client.post(f"/investigations/{inv_id}/share", headers=h, json={"email": "rev@x.com"})).status_code == 200
        assert (await client.get(f"/investigations/{inv_id}", headers=rh)).status_code == 200
        assert (await client.post(f"/investigations/{inv_id}/pause", headers=rh)).status_code == 403
        g = await client.get(f"/investigations/{inv_id}/graph", headers=rh)
        nid = g.json()["nodes"][0]["id"]
        assert (await client.post(f"/nodes/{nid}/comments", headers=rh, json={"body": "Looks good"})).status_code == 200


@pytest.mark.asyncio
async def test_step_mode_reject_and_ws_manager():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        tok = (await client.post("/auth/register", json={"email": "rej@x.com", "name": "R", "password": "pw"})).json()["token"]
        h = {"Authorization": f"Bearer {tok}"}
        inv_id = (
            await client.post(
                "/investigations",
                headers=h,
                json={"title": "Step Reject", "goal": "Inspect", "autonomy_level": "step", "permission_accepted": True},
            )
        ).json()["id"]
        await client.post(
            f"/investigations/{inv_id}/artifacts",
            headers=h,
            files={"file": ("a.bin", b"ABCD", "application/octet-stream")},
        )
        await client.post(f"/investigations/{inv_id}/start?sync_steps=1", headers=h)
        g = await client.get(f"/investigations/{inv_id}/graph", headers=h)
        pnode = next(n for n in g.json()["nodes"] if n["type"] == "probe")
        rej = await client.post(f"/nodes/{pnode['id']}/reject", headers=h)
        assert rej.status_code == 200
        assert rej.json()["rejected"] is True

    mgr = ConnectionManager()
    ws = AsyncMock()
    await mgr.connect("i1", ws)
    await mgr.broadcast("i1", {"type": "ping"})
    ws.send_json.assert_awaited_once()
    mgr.disconnect("i1", ws)


def test_stuck_monitor_all_remaining_triggers():
    # Flat confidence over 8+8 steps
    r1 = evaluate_stuck_triggers([], [0.5] * 16, ["h1"], {"max_cost_usd": 5, "max_probe_runs": 50, "max_wall_seconds": 1800}, 0.1, 10, [])
    assert r1.trigger == "flat_confidence"

    # Repeated hypothesis
    r2 = evaluate_stuck_triggers([], [0.5, 0.6], ["Same hyp", "same hyp"], {"max_cost_usd": 5, "max_probe_runs": 50, "max_wall_seconds": 1800}, 0.1, 10, [])
    assert r2.trigger == "repeated_hypothesis"

    # 80% cost, runs, time
    r3 = evaluate_stuck_triggers([], [0.5], ["h1"], {"max_cost_usd": 10.0, "max_probe_runs": 50, "max_wall_seconds": 1800}, 8.5, 10, [])
    assert r3.trigger == "budget_80_percent_cost"

    r4 = evaluate_stuck_triggers([{"probe": "p", "exit_code": 0}] * 8, [0.5], ["h1"], {"max_cost_usd": 10.0, "max_probe_runs": 10, "max_wall_seconds": 1800}, 1.0, 10, [])
    assert r4.trigger == "budget_80_percent_runs"

    r5 = evaluate_stuck_triggers([], [0.5], ["h1"], {"max_cost_usd": 10.0, "max_probe_runs": 50, "max_wall_seconds": 100}, 1.0, 85, [])
    assert r5.trigger == "budget_80_percent_time"

    r6 = evaluate_stuck_triggers([], [0.5], ["h1"], {"max_cost_usd": 10.0, "max_probe_runs": 50, "max_wall_seconds": 100}, 1.0, 10, [{"statement": "F", "confidence": 0.6, "evidence_against": ["e1"]}])
    assert r6.trigger == "contradicting_evidence"


@pytest.mark.asyncio
async def test_claude_adapter_mocked_client():
    fake_resp = SimpleNamespace(
        content=[SimpleNamespace(type="text", text="ok"), SimpleNamespace(type="tool_use", id="t1", name="record_reasoning", input={"hypothesis": "h"})],
        usage=SimpleNamespace(input_tokens=100, output_tokens=50),
    )
    fake_client = SimpleNamespace(messages=SimpleNamespace(create=AsyncMock(return_value=fake_resp)))
    with patch("anthropic.AsyncAnthropic", return_value=fake_client):
        adapter = ClaudeAdapter(api_key="test-key", model="claude-sonnet-5-5")
        out = await adapter.send([{"role": "user", "content": "hi"}], [])
        assert out.provider == "claude"
        assert len(out.tool_calls) == 1
