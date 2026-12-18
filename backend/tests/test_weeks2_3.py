import os
from pathlib import Path

import pytest

os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///./data/test_weeks2_3.db"
os.environ["ARTIFACT_DIR"] = "./data/test_weeks2_3_artifacts"
os.environ["KITS_DIR"] = str((Path(__file__).resolve().parents[2] / "kits").resolve())

from app.db.session import Base, engine  # noqa: E402
from app.engine.agent import interpret_probe_result  # noqa: E402
from app.engine.stuck_monitor import evaluate_drift  # noqa: E402
from app.llm.adapter import LLMAdapter, LLMResponse, MockLLMAdapter, ToolCall  # noqa: E402
from evals.eval_harness import run_eval_suite  # noqa: E402


@pytest.fixture(autouse=True)
async def setup_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    yield


def test_drift_detection_fr52():
    ok = evaluate_drift(0.85)
    assert ok.is_stuck is False
    drifted = evaluate_drift(0.25, tried=["hex_view (exit=0)"], believed=["Header"])
    assert drifted.is_stuck is True
    assert drifted.trigger == "goal_drift"
    assert len(drifted.questions) >= 1


class _InconclusiveAdapter(LLMAdapter):
    async def send(self, messages, tools, system_prompt=""):
        return LLMResponse(
            text="",
            tool_calls=[
                ToolCall(
                    id="i1",
                    name="interpret_result",
                    input={"verdict": "inconclusive", "rationale": "Only partial bytes inspected"},
                )
            ],
        )


@pytest.mark.asyncio
async def test_interpret_probe_result_verdicts():
    # Failed probe -> always refutes
    v1, _, _ = await interpret_probe_result(MockLLMAdapter(), "h", "c", "r", 1, {}, "")
    assert v1 == "refutes"

    # all_valid=false -> always refutes
    v2, _, _ = await interpret_probe_result(MockLLMAdapter(), "h", "c", "r", 0, {"all_valid": False}, "")
    assert v2 == "refutes"

    # Model-evaluated inconclusive
    v3, rat, _ = await interpret_probe_result(_InconclusiveAdapter(), "h", "c", "r", 0, {"lines": []}, "{}")
    assert v3 == "inconclusive"
    assert "partial" in rat


@pytest.mark.asyncio
async def test_eval_harness_runs_corpus():
    results = await run_eval_suite(adapter=MockLLMAdapter(), max_steps=5)
    assert len(results) == 2
    assert all(r.passed for r in results)
