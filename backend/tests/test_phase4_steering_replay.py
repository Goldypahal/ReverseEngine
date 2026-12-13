import os
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./data/test_phase4.db"
os.environ["ARTIFACT_DIR"] = "./data/test_phase4_artifacts"
os.environ["KITS_DIR"] = str((Path(__file__).resolve().parents[2] / "kits").resolve())

from app.db.models import Branch, Node  # noqa: E402
from app.db.session import Base, async_session_factory, engine  # noqa: E402
from app.engine.agent import _collect_branch_with_ancestors, resume_running_investigations, runner  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture(autouse=True)
async def setup_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield


@pytest.mark.asyncio
async def test_subtree_prune_leaves_siblings_active():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/auth/register", json={"email": "p4@example.com", "name": "P4", "password": "pw"})
        h = {"Authorization": f"Bearer {r.json()['token']}"}
        inv = await client.post(
            "/investigations",
            headers=h,
            json={"title": "Subtree", "goal": "Test", "permission_accepted": True},
        )
        inv_id = inv.json()["id"]
        g = await client.get(f"/investigations/{inv_id}/graph", headers=h)
        root_id = g.json()["nodes"][0]["id"]
        branch_id = g.json()["branches"][0]["id"]

        async with async_session_factory() as db:
            sib = Node(investigation_id=inv_id, branch_id=branch_id, parent_ids=[root_id], type="hypothesis", title="Sibling", body="keep")
            target = Node(investigation_id=inv_id, branch_id=branch_id, parent_ids=[root_id], type="hypothesis", title="Target", body="prune")
            db.add_all([sib, target])
            await db.flush()
            child = Node(investigation_id=inv_id, branch_id=branch_id, parent_ids=[target.id], type="probe", title="Child", body="prune")
            db.add(child)
            await db.commit()
            sib_id, target_id, child_id = sib.id, target.id, child.id

        pr = await client.post(f"/nodes/{target_id}/prune", headers=h, json={"reason": "Dead branch"})
        assert pr.status_code == 200
        assert set(pr.json()["pruned_node_ids"]) == {target_id, child_id}

        async with async_session_factory() as db:
            assert (await db.get(Node, sib_id)).status == "active"
            assert (await db.get(Node, target_id)).status == "pruned"
            assert (await db.get(Node, child_id)).status == "pruned"
            assert (await db.get(Branch, branch_id)).active is True


@pytest.mark.asyncio
async def test_fork_inherits_ancestor_knowledge():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/auth/register", json={"email": "fork@example.com", "name": "F", "password": "pw"})
        h = {"Authorization": f"Bearer {r.json()['token']}"}
        inv = await client.post(
            "/investigations",
            headers=h,
            json={"title": "Fork Ancestors", "goal": "Test", "permission_accepted": True},
        )
        inv_id = inv.json()["id"]
        g = await client.get(f"/investigations/{inv_id}/graph", headers=h)
        root_id = g.json()["nodes"][0]["id"]

        fk = await client.post(f"/nodes/{root_id}/fork", headers=h, json={"hint": "Try XOR"})
        new_branch_id = fk.json()["branch_id"]

        async with async_session_factory() as db:
            new_branch = await db.get(Branch, new_branch_id)
            nodes = await _collect_branch_with_ancestors(db, inv_id, new_branch)
            ids = {n.id for n in nodes}
            assert root_id in ids


@pytest.mark.asyncio
async def test_replay_from_event_log_and_why_temporal_evidence():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/auth/register", json={"email": "rep@example.com", "name": "R", "password": "pw"})
        h = {"Authorization": f"Bearer {r.json()['token']}"}
        inv = await client.post(
            "/investigations",
            headers=h,
            json={"title": "Replay", "goal": "Inspect", "autonomy_level": "auto", "permission_accepted": True},
        )
        inv_id = inv.json()["id"]
        await client.post(
            f"/investigations/{inv_id}/artifacts",
            headers=h,
            files={"file": ("a.bin", b"ABCD1234", "application/octet-stream")},
        )
        await client.post(f"/investigations/{inv_id}/start?sync_steps=2", headers=h)

        rep1 = await client.get(f"/investigations/{inv_id}/replay?up_to_seq=2", headers=h)
        assert rep1.status_code == 200
        assert rep1.json()["events_applied"] == 2

        rep_all = await client.get(f"/investigations/{inv_id}/replay", headers=h)
        assert rep_all.json()["events_applied"] > 2
        assert len(rep_all.json()["probe_runs"]) >= 1

        g = await client.get(f"/investigations/{inv_id}/graph", headers=h)
        first_node_id = g.json()["nodes"][0]["id"]
        why = await client.get(f"/nodes/{first_node_id}/why", headers=h)
        assert why.status_code == 200
        # First node should not see later result nodes in available_evidence_at_moment
        assert len(why.json()["available_evidence_at_moment"]) == 0


@pytest.mark.asyncio
async def test_resume_running_investigations_on_restart():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/auth/register", json={"email": "rst@example.com", "name": "R", "password": "pw"})
        h = {"Authorization": f"Bearer {r.json()['token']}"}
        inv = await client.post(
            "/investigations",
            headers=h,
            json={"title": "Restart", "goal": "Inspect", "autonomy_level": "auto", "permission_accepted": True},
        )
        inv_id = inv.json()["id"]
        await client.post(
            f"/investigations/{inv_id}/artifacts",
            headers=h,
            files={"file": ("a.bin", b"ABCD1234", "application/octet-stream")},
        )
        await client.post(f"/investigations/{inv_id}/start", headers=h)
        # Simulate server restart by clearing runner tasks
        for t in list(runner.tasks.values()):
            t.cancel()
        runner.tasks.clear()

        resumed_count = await resume_running_investigations()
        assert resumed_count >= 1
        # Clean up background task
        for t in list(runner.tasks.values()):
            t.cancel()
        runner.tasks.clear()
