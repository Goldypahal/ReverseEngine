from dataclasses import dataclass, field
from typing import Any

from app.config import settings


@dataclass
class StuckCheckResult:
    is_stuck: bool
    trigger: str | None = None
    summary: str = ""
    what_was_tried: list[str] = field(default_factory=list)
    what_is_believed: list[str] = field(default_factory=list)
    questions: list[str] = field(default_factory=list)


def evaluate_stuck_triggers(
    probe_runs: list[dict[str, Any]],
    confidence_history: list[float],
    hypotheses: list[str],
    budgets: dict[str, Any],
    spent_cost_usd: float,
    elapsed_seconds: float,
    findings: list[dict[str, Any]],
) -> StuckCheckResult:
    """Evaluate FR-50 stuck detection rules and produce FR-51 checkpoint details."""
    tried = [f"{r.get('probe')} (exit={r.get('exit_code')})" for r in probe_runs[-5:]]
    believed = [f.get("statement", "") for f in findings[-3:]] or hypotheses[-2:]

    # 1. Same probe fails 3 times in a row
    if len(probe_runs) >= settings.stuck_probe_repeat_failures:
        tail = probe_runs[-settings.stuck_probe_repeat_failures :]
        if all(r.get("exit_code", 0) != 0 for r in tail) and len({r.get("probe") for r in tail}) == 1:
            probe_name = tail[0].get("probe", "unknown")
            return StuckCheckResult(
                is_stuck=True,
                trigger="repeated_probe_failure",
                summary=f"Probe '{probe_name}' failed {settings.stuck_probe_repeat_failures} times in a row.",
                what_was_tried=tried,
                what_is_believed=believed,
                questions=[
                    f"Should I try a different probe instead of '{probe_name}'?",
                    "Are the target inputs or parameters formatted as expected?",
                ],
            )

    # 2. Mean confidence does not rise over 8 steps
    n_steps = settings.stuck_no_confidence_steps
    if len(confidence_history) >= n_steps * 2:
        prev_mean = sum(confidence_history[-n_steps * 2 : -n_steps]) / n_steps
        curr_mean = sum(confidence_history[-n_steps:]) / n_steps
        if curr_mean <= prev_mean + 0.001:
            return StuckCheckResult(
                is_stuck=True,
                trigger="flat_confidence",
                summary=f"Mean confidence has not risen over the last {n_steps} steps ({curr_mean:.2f} vs {prev_mean:.2f}).",
                what_was_tried=tried,
                what_is_believed=believed,
                questions=[
                    "Can you provide a hint about the structure or expected behavior?",
                    "Should I fork from an earlier node or prune the current branch?",
                ],
            )

    # 3. Hypothesis repeats
    if len(hypotheses) >= 2 and hypotheses[-1].strip().lower() == hypotheses[-2].strip().lower():
        return StuckCheckResult(
            is_stuck=True,
            trigger="repeated_hypothesis",
            summary=f"The same hypothesis repeated: '{hypotheses[-1][:120]}'.",
            what_was_tried=tried,
            what_is_believed=believed,
            questions=[
                "What alternative hypothesis should I test next?",
                "Should I stop exploring this line of inquiry?",
            ],
        )

    # 4. 80% of any budget is used
    ratio = settings.stuck_budget_warning_ratio
    max_cost = float(budgets.get("max_cost_usd", 5.0))
    max_runs = int(budgets.get("max_probe_runs", 50))
    max_time = float(budgets.get("max_wall_seconds", 1800))
    if max_cost > 0 and spent_cost_usd >= max_cost * ratio and spent_cost_usd < max_cost:
        return StuckCheckResult(
            is_stuck=True,
            trigger="budget_80_percent_cost",
            summary=f"LLM cost reached ${spent_cost_usd:.4f} (>= {int(ratio*100)}% of ${max_cost:.2f} budget).",
            what_was_tried=tried,
            what_is_believed=believed,
            questions=["Continue with remaining budget, increase budget, or stop here?"],
        )
    if max_runs > 0 and len(probe_runs) >= int(max_runs * ratio) and len(probe_runs) < max_runs:
        return StuckCheckResult(
            is_stuck=True,
            trigger="budget_80_percent_runs",
            summary=f"Probe runs reached {len(probe_runs)} (>= {int(ratio*100)}% of {max_runs} max runs).",
            what_was_tried=tried,
            what_is_believed=believed,
            questions=["Continue with remaining probe runs or wrap up the living spec?"],
        )
    if max_time > 0 and elapsed_seconds >= max_time * ratio and elapsed_seconds < max_time:
        return StuckCheckResult(
            is_stuck=True,
            trigger="budget_80_percent_time",
            summary=f"Elapsed wall-clock time reached {int(elapsed_seconds)}s (>= {int(ratio*100)}% of {int(max_time)}s).",
            what_was_tried=tried,
            what_is_believed=believed,
            questions=["Continue or stop investigation?"],
        )

    # 5. Strongly contradicting evidence exists for a key finding
    for f in findings:
        if f.get("evidence_against") and f.get("confidence", 0.0) >= settings.stuck_contradiction_threshold:
            return StuckCheckResult(
                is_stuck=True,
                trigger="contradicting_evidence",
                summary=f"Finding '{f.get('statement', '')[:100]}' has contradicting evidence.",
                what_was_tried=tried,
                what_is_believed=believed,
                questions=[
                    "Should this finding be marked rejected or refined?",
                    "Which evidence source should take precedence?",
                ],
            )

    return StuckCheckResult(is_stuck=False)


def evaluate_drift(
    goal_relevance_score: float | None,
    tried: list[str] | None = None,
    believed: list[str] | None = None,
    threshold: float = 0.4,
) -> StuckCheckResult:
    """Evaluate FR-52: raise a drift warning when active branch relevance to goal falls below threshold."""
    if goal_relevance_score is not None and goal_relevance_score < threshold:
        return StuckCheckResult(
            is_stuck=True,
            trigger="goal_drift",
            summary=f"Active branch relevance to goal fell to {goal_relevance_score:.2f} (threshold {threshold:.2f}).",
            what_was_tried=tried or [],
            what_is_believed=believed or [],
            questions=[
                "Is this line of inquiry still aligned with your goal?",
                "Should I prune this branch or fork with a new hint?",
            ],
        )
    return StuckCheckResult(is_stuck=False)
