import os
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./data/test_phase2.db"
os.environ["ARTIFACT_DIR"] = "./data/test_phase2_artifacts"
os.environ["KITS_DIR"] = str((Path(__file__).resolve().parents[2] / "kits").resolve())

from app.config import settings  # noqa: E402
from app.db.models import Finding, Investigation, Node  # noqa: E402
from app.db.session import Base, async_session_factory, engine  # noqa: E402
from app.engine.agent import _probe_supports_claim, run_single_step, summarize_state_of_knowledge  # noqa: E402
from app.engine.stuck_monitor import evaluate_stuck_triggers  # noqa: E402
from app.llm.adapter import LLMAdapter, LLMResponse, ToolCall, estimate_cost_usd, get_llm_adapter  # noqa: E402
from app.main import app  # noqa: E402
from app.probes.sdk import KitRegistry  # noqa: E402


@pytest.fixture(autouse=True)
async def setup_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield


def test_claude_missing_key_raises_no_silent_fallback():
    orig_prov = settings.llm_provider
    orig_key = settings.anthropic_api_key
    try:
        settings.llm_provider = "claude"
        settings.anthropic_api_key = ""
        with pytest.raises(RuntimeError, match="ANTHROPIC_API_KEY"):
            get_llm_adapter()
    finally:
        settings.llm_provider = orig_prov
        settings.anthropic_api_key = orig_key


def test_model_price_table():
    assert settings.claude_model == "claude-sonnet-5-5"
    c_sonnet = estimate_cost_usd("claude-sonnet-5-5", 1_000_000, 1_000_000)
    c_haiku = estimate_cost_usd("claude-3-5-haiku-latest", 1_000_000, 1_000_000)
    assert c_sonnet == 18.0
    assert c_haiku == 4.8


def test_all_valid_false_is_contradicting():
    assert _probe_supports_claim(0, {"all_valid": False}) is False
    assert _probe_supports_claim(0, {"all_valid": True}) is True
    assert _probe_supports_claim(1, {"all_valid": True}) is False


def test_stuck_checkpoint_has_tried_believed_and_questions():
    res = evaluate_stuck_triggers(
        probe_runs=[
            {"probe": "hex_view", "exit_code": 1},
            {"probe": "hex_view", "exit_code": 1},
            {"probe": "hex_view", "exit_code": 1},
        ],
        confidence_history=[0.3, 0.3],
        hypotheses=["Header is 8 bytes"],
        budgets={"max_cost_usd": 5.0, "max_probe_runs": 50, "max_wall_seconds": 1800},
        spent_cost_usd=0.01,
        elapsed_seconds=5,
        findings=[{"statement": "Header has magic bytes", "confidence": 0.5, "evidence_against": []}],
    )
    assert res.is_stuck is True
    assert len(res.what_was_tried) == 3
    assert len(res.what_is_believed) >= 1
    assert 1 <= len(res.questions) <= 3


class _NoProbeAdapter(LLMAdapter):
    async def send(self, messages, tools, system_prompt=""):
        return LLMResponse(
            text="I have no probe to run.",
            tool_calls=[
                ToolCall(
                    id="r1",
                    name="record_reasoning",
                    input={
                        "hypothesis": "Need more info",
                        "confirm_criteria": "N/A",
                        "refute_criteria": "N/A",
                        "plain_explanation": "No probe selected",
                        "goal_satisfied": False,
                    },
                )
            ],
        )


@pytest.mark.asyncio
async def test_turn_without_probe_does_not_complete():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/auth/register", json={"email": "p2@example.com", "name": "P2", "password": "pw"})
        h = {"Authorization": f"Bearer {r.json()['token']}"}
        inv = await client.post(
            "/investigations",
            headers=h,
            json={"title": "No Probe", "goal": "Inspect", "autonomy_level": "auto", "permission_accepted": True},
        )
        inv_id = inv.json()["id"]
        async with async_session_factory() as db:
            row = await db.get(Investigation, inv_id)
            row.status = "running"
            await db.commit()
            await run_single_step(db, inv_id, KitRegistry(), _NoProbeAdapter())
            await db.commit()
            await run_single_step(db, inv_id, KitRegistry(), _NoProbeAdapter())
            await db.commit()
        g = await client.get(f"/investigations/{inv_id}/graph", headers=h)
        assert g.json()["investigation_status"] == "waiting"


@pytest.mark.asyncio
async def test_dependent_findings_update_on_verdict():
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        r = await client.post("/auth/register", json={"email": "dep@example.com", "name": "Dep", "password": "pw"})
        h = {"Authorization": f"Bearer {r.json()['token']}"}
        inv = await client.post(
            "/investigations",
            headers=h,
            json={"title": "Dep Findings", "goal": "Inspect", "permission_accepted": True},
        )
        inv_id = inv.json()["id"]
        g = await client.get(f"/investigations/{inv_id}/graph", headers=h)
        branch_id = g.json()["branches"][0]["id"]

        async with async_session_factory() as db:
            n1 = Node(investigation_id=inv_id, branch_id=branch_id, type="finding", title="F1", body="F1", created_by="agent")
            n2 = Node(investigation_id=inv_id, branch_id=branch_id, type="finding", title="F2", body="F2", created_by="agent")
            db.add_all([n1, n2])
            await db.flush()
            f1 = Finding(investigation_id=inv_id, node_id=n1.id, statement="F1", confidence=0.8, evidence_for=["ev1"])
            f2 = Finding(investigation_id=inv_id, node_id=n2.id, statement="F2", confidence=0.8, evidence_for=["ev1"])
            db.add_all([f1, f2])
            await db.commit()
            f1_id, f2_id = f1.id, f2.id

        vr = await client.post(f"/findings/{f1_id}/verdict", headers=h, json={"verdict": "rejected"})
        assert vr.status_code == 200
        assert f2_id in vr.json()["updated_dependents"]
        async with async_session_factory() as db:
            f2_row = await db.get(Finding, f2_id)
            assert f2_row.confidence <= 0.5


def test_state_of_knowledge_summarization():
    nodes = [Node(investigation_id="1", branch_id="1", type="hypothesis", title=f"H{i}", body="b") for i in range(10)]
    sok = summarize_state_of_knowledge(nodes, [])
    assert "Running State of Knowledge" in sok
