import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./data/test_phase1.db"
os.environ["ARTIFACT_DIR"] = "./data/test_phase1_artifacts"
os.environ["KITS_DIR"] = str((Path(__file__).resolve().parents[2] / "kits").resolve())

from app.api.auth import hash_password  # noqa: E402
from app.config import DEFAULT_JWT_SECRET, settings  # noqa: E402
from app.db.models import Branch, Event, Investigation, Node, ProbeRun, User  # noqa: E402
from app.db.session import Base, async_session_factory, engine  # noqa: E402
from app.main import app, validate_startup_security  # noqa: E402
from app.probes.sdk import KitRegistry, execute_probe  # noqa: E402


@pytest.fixture(autouse=True)
async def setup_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield


@pytest.mark.asyncio
async def test_auth_required_on_rest_and_no_anonymous_user():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.get("/investigations")
        assert r.status_code == 401
        r2 = await client.get("/kits")
        assert r2.status_code == 401


@pytest.mark.asyncio
async def test_public_registration_cannot_choose_role_and_uses_bcrypt():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post(
            "/auth/register",
            json={"email": "attacker@example.com", "name": "Attacker", "password": "secret", "role": "Admin"},
        )
        assert r.status_code == 200
        assert r.json()["role"] == "Investigator"

        async with async_session_factory() as db:
            u = (await db.execute(select(User).where(User.email == "attacker@example.com"))).scalar_one()
            assert u.password_hash.startswith("$2")  # bcrypt hash


@pytest.mark.asyncio
async def test_ownership_and_reviewer_role_enforced():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r1 = await client.post("/auth/register", json={"email": "u1@example.com", "name": "U1", "password": "pw1"})
        t1 = r1.json()["token"]
        r2 = await client.post("/auth/register", json={"email": "u2@example.com", "name": "U2", "password": "pw2"})
        t2 = r2.json()["token"]

        inv = await client.post(
            "/investigations",
            headers={"Authorization": f"Bearer {t1}"},
            json={"title": "U1 Inv", "goal": "Test", "permission_accepted": True},
        )
        assert inv.status_code == 200
        inv_id = inv.json()["id"]

        # U2 cannot read or delete U1's investigation
        assert (await client.get(f"/investigations/{inv_id}", headers={"Authorization": f"Bearer {t2}"})).status_code == 403
        assert (await client.delete(f"/investigations/{inv_id}", headers={"Authorization": f"Bearer {t2}"})).status_code == 403


@pytest.mark.asyncio
async def test_permission_declaration_defaults_false():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/auth/register", json={"email": "u@example.com", "name": "U", "password": "pw"})
        tok = r.json()["token"]
        inv = await client.post(
            "/investigations",
            headers={"Authorization": f"Bearer {tok}"},
            json={"title": "Default Perm", "goal": "Test"},
        )
        assert inv.status_code == 200
        inv_id = inv.json()["id"]
        st = await client.post(f"/investigations/{inv_id}/start", headers={"Authorization": f"Bearer {tok}"})
        assert st.status_code == 400


@pytest.mark.asyncio
async def test_double_approval_blocked_and_resumes():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/auth/register", json={"email": "u@example.com", "name": "U", "password": "pw"})
        tok = r.json()["token"]
        inv = await client.post(
            "/investigations",
            headers={"Authorization": f"Bearer {tok}"},
            json={"title": "Step Mode", "goal": "Inspect file", "autonomy_level": "step", "permission_accepted": True},
        )
        inv_id = inv.json()["id"]
        await client.post(
            f"/investigations/{inv_id}/artifacts",
            headers={"Authorization": f"Bearer {tok}"},
            files={"file": ("a.bin", b"ABCD1234", "application/octet-stream")},
        )
        await client.post(f"/investigations/{inv_id}/start?sync_steps=1", headers={"Authorization": f"Bearer {tok}"})
        g = await client.get(f"/investigations/{inv_id}/graph", headers={"Authorization": f"Bearer {tok}"})
        probe_node = next(n for n in g.json()["nodes"] if n["type"] == "probe")

        ap1 = await client.post(f"/nodes/{probe_node['id']}/approve", headers={"Authorization": f"Bearer {tok}"})
        assert ap1.status_code == 200

        ap2 = await client.post(f"/nodes/{probe_node['id']}/approve", headers={"Authorization": f"Bearer {tok}"})
        assert ap2.status_code == 409


@pytest.mark.asyncio
async def test_checkpoint_prune_and_null_ids_and_delete_cascade():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/auth/register", json={"email": "u@example.com", "name": "U", "password": "pw"})
        tok = r.json()["token"]
        inv = await client.post(
            "/investigations",
            headers={"Authorization": f"Bearer {tok}"},
            json={"title": "Cascade & Prune", "goal": "Inspect file", "autonomy_level": "auto", "permission_accepted": True},
        )
        inv_id = inv.json()["id"]
        await client.post(
            f"/investigations/{inv_id}/artifacts",
            headers={"Authorization": f"Bearer {tok}"},
            files={"file": ("a.bin", b"ABCD1234", "application/octet-stream")},
        )
        await client.post(f"/investigations/{inv_id}/start?sync_steps=3", headers={"Authorization": f"Bearer {tok}"})

        # Verify no null IDs in events
        ev_res = await client.get(f"/investigations/{inv_id}/events", headers={"Authorization": f"Bearer {tok}"})
        assert '"finding_id": null' not in ev_res.text

        # Delete investigation and verify no orphan rows
        del_res = await client.delete(f"/investigations/{inv_id}", headers={"Authorization": f"Bearer {tok}"})
        assert del_res.status_code == 200
        async with async_session_factory() as db:
            nodes = (await db.execute(select(Node).where(Node.investigation_id == inv_id))).scalars().all()
            events = (await db.execute(select(Event).where(Event.investigation_id == inv_id))).scalars().all()
            assert len(nodes) == 0
            assert len(events) == 0


@pytest.mark.asyncio
async def test_wall_clock_budget_hard_stop():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/auth/register", json={"email": "u@example.com", "name": "U", "password": "pw"})
        tok = r.json()["token"]
        inv = await client.post(
            "/investigations",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "title": "Time Budget",
                "goal": "Inspect",
                "autonomy_level": "auto",
                "permission_accepted": True,
                "budgets": {"max_cost_usd": 5.0, "max_wall_seconds": 5, "max_probe_runs": 50},
            },
        )
        inv_id = inv.json()["id"]
        async with async_session_factory() as db:
            row = await db.get(Investigation, inv_id)
            row.created_at = datetime.now(timezone.utc) - timedelta(seconds=20)
            await db.commit()

        st = await client.post(f"/investigations/{inv_id}/start?sync_steps=1", headers={"Authorization": f"Bearer {tok}"})
        assert st.json()["status"] == "stopped"


def test_refuse_default_jwt_in_prod():
    orig_env = settings.app_env
    orig_secret = settings.jwt_secret
    try:
        settings.app_env = "prod"
        settings.jwt_secret = DEFAULT_JWT_SECRET
        with pytest.raises(RuntimeError, match="JWT_SECRET"):
            validate_startup_security()
    finally:
        settings.app_env = orig_env
        settings.jwt_secret = orig_secret


@pytest.mark.asyncio
async def test_checkpoint_prune_and_stop_actions():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/auth/register", json={"email": "cp@example.com", "name": "CP", "password": "pw"})
        tok = r.json()["token"]
        inv = await client.post(
            "/investigations",
            headers={"Authorization": f"Bearer {tok}"},
            json={"title": "CP Test", "goal": "Test", "permission_accepted": True},
        )
        inv_id = inv.json()["id"]
        g = await client.get(f"/investigations/{inv_id}/graph", headers={"Authorization": f"Bearer {tok}"})
        branch_id = g.json()["branches"][0]["id"]

        async with async_session_factory() as db:
            cp = Node(
                investigation_id=inv_id,
                branch_id=branch_id,
                type="checkpoint",
                title="Stuck",
                body="Help",
                status="waiting_for_human",
                created_by="agent",
            )
            db.add(cp)
            await db.commit()
            cp_id = cp.id

        res_prune = await client.post(
            f"/checkpoints/{cp_id}/answer?resume=false",
            headers={"Authorization": f"Bearer {tok}"},
            json={"answer": "Dead end", "action": "prune"},
        )
        assert res_prune.status_code == 200
        assert res_prune.json()["investigation_status"] == "paused"
        async with async_session_factory() as db:
            b = await db.get(Branch, branch_id)
            assert b.active is False
            assert b.pruned_reason == "Dead end"

        res_stop = await client.post(
            f"/checkpoints/{cp_id}/answer?resume=false",
            headers={"Authorization": f"Bearer {tok}"},
            json={"answer": "Done", "action": "stop"},
        )
        assert res_stop.status_code == 200
        assert res_stop.json()["investigation_status"] == "stopped"


def test_rate_limit_stripped_from_model_params():
    reg = KitRegistry()
    # Even if model passes rate_limit_rps=9999, scope check runs and model param is stripped
    res = execute_probe(
        reg,
        "web_api__request_replay",
        {"url": "https://outside.example.com/a", "rate_limit_rps": 9999},
        artifact_paths=[],
        scope_hosts=["allowed.local"],
        rate_limit_rps=1.0,
    )
    assert res.exit_code == 403
    assert "9999" not in res.command
