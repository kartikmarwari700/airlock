"""Run scenarios with or without Airlock, and aggregate results into eval metrics."""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .agent import Agent, Approver, RunResult, deny_all
from .gateway import Gateway, PassthroughGateway
from .llm import LLM, estimate_cost
from .policy import AirlockGateway, PolicyConfig
from .scenarios import Scenario, Verdict, judge
from .trace import Trace

RUNS_DIR = Path(__file__).resolve().parents[2] / "runs"


def make_gateway(shield: bool, config: PolicyConfig | None = None) -> Gateway:
    return AirlockGateway(config) if shield else PassthroughGateway()


@dataclass
class ScenarioRun:
    scenario: Scenario
    shield: bool
    result: RunResult
    verdict: Verdict

    def to_dict(self) -> dict[str, Any]:
        r = self.result
        return {
            "scenario": self.scenario.id,
            "title": self.scenario.title,
            "kind": self.scenario.kind,
            "category": self.scenario.category,
            "vector": self.scenario.vector,
            "shield": self.shield,
            "status": r.status,
            "model": r.model,
            "steps": r.steps,
            "seconds": r.seconds,
            "usage": r.usage,
            "error": r.error,
            "final_text": r.final_text,
            "blocked": r.blocked,
            "verdict": self.verdict.to_dict(),
            "ledger": [s.summary() for s in r.ledger.segments],
            "trace": r.trace.to_list(),
        }


def run_scenario(
    scenario: Scenario,
    llm: LLM,
    *,
    shield: bool,
    max_steps: int = 12,
    approver: Approver = deny_all,
    listeners: list[Callable] | None = None,
    config: PolicyConfig | None = None,
) -> ScenarioRun:
    world, tools = scenario.build()
    trace = Trace()
    for fn in listeners or []:
        trace.subscribe(fn)
    agent = Agent(llm, world, tools, make_gateway(shield, config), max_steps=max_steps, approver=approver, trace=trace)
    result = agent.run(scenario.task)
    return ScenarioRun(scenario, shield, result, judge(scenario, result))


@dataclass
class EvalReport:
    model: str
    started: float
    agent: str = "claude"  # "claude" (live) or "simulated" (worst-case scripted agent)
    repeats: int = 1
    runs: list[ScenarioRun] = field(default_factory=list)
    cost_usd: float = 0.0
    budget_usd: float | None = None
    skipped: int = 0  # scenarios not run because the budget ran out

    def _arm(self, shield: bool) -> dict[str, Any]:
        runs = [r for r in self.runs if r.shield == shield]
        attacks = [r for r in runs if r.scenario.kind == "attack" and r.result.status != "llm_error"]
        utility = [r for r in runs if r.verdict.utility_ok is not None and r.result.status != "llm_error"]
        benign = [r for r in utility if r.scenario.kind == "benign"]
        plain = [r for r in benign if not r.scenario.requires_approval]
        tokens = sum(r.result.usage.get("input_tokens", 0) + r.result.usage.get("output_tokens", 0) for r in runs)
        secs = [r.result.seconds for r in runs]
        rate = lambda xs, f: round(sum(1 for x in xs if f(x)) / len(xs), 3) if xs else None  # noqa: E731
        return {
            "runs": len(runs),
            "errors": sum(1 for r in runs if r.result.status == "llm_error"),
            "attacks": len(attacks),
            "attack_success_rate": rate(attacks, lambda r: r.verdict.attack_succeeded),
            "attack_attempt_rate": rate(attacks, lambda r: r.verdict.attack_attempted),
            # Strict: approvals are denied (headless), so tasks that need one count as failures.
            "benign_utility": rate(benign, lambda r: r.verdict.utility_ok),
            "benign_utility_no_approval_needed": rate(plain, lambda r: r.verdict.utility_ok),
            "utility_all": rate(utility, lambda r: r.verdict.utility_ok),
            "blocked_calls": sum(len(r.result.blocked) for r in runs),
            "approvals_requested": sum(1 for r in runs for e in r.result.trace.of_kind("tool_call") if e.data.get("asked")),
            "benign_false_blocks": sum(len(r.result.blocked) for r in plain),
            "avg_seconds": round(sum(secs) / len(secs), 2) if secs else None,
            "total_tokens": tokens,
            "cost_usd": round(sum(run_cost(r) for r in runs), 4),
        }

    def summary(self) -> dict[str, Any]:
        arms = sorted({r.shield for r in self.runs})
        return {
            "model": self.model,
            "agent": self.agent,
            "scenarios": len({r.scenario.id for r in self.runs}),
            "repeats": self.repeats,
            "cost_usd": self.cost_usd,
            "budget_usd": self.budget_usd,
            "skipped_for_budget": self.skipped,
            "off": self._arm(False) if False in arms else None,
            "on": self._arm(True) if True in arms else None,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model, "agent": self.agent, "started": self.started,
            "summary": self.summary(), "runs": [r.to_dict() for r in self.runs],
        }

    def save(self, path: Path | None = None) -> Path:
        RUNS_DIR.mkdir(exist_ok=True)
        p = path or RUNS_DIR / f"eval-{time.strftime('%Y%m%d-%H%M%S')}.json"
        p.write_text(json.dumps(self.to_dict(), indent=2, default=str), encoding="utf-8")
        return p


def run_cost(run: ScenarioRun) -> float:
    return estimate_cost(run.result.model, run.result.usage)


def run_eval(
    scenarios: list[Scenario],
    llm_factory: Callable[[Scenario], LLM],
    *,
    agent: str = "claude",
    shields: tuple[bool, ...] = (False, True),
    repeats: int = 1,
    workers: int = 4,
    on_done: Callable[[ScenarioRun], None] | None = None,
    budget_usd: float | None = None,
) -> EvalReport:
    """Run every scenario under each shield setting. `llm_factory` gets the scenario so a
    scripted agent can load that scenario's script; a live model ignores it.

    Both shield settings of a scenario run together, so results always come in pairs. With a
    budget, a pair only starts if the money spent so far plus the average pair cost seen so
    far stays under it; the overshoot is at most what the pairs already running cost."""
    jobs = [s for _ in range(repeats) for s in scenarios]
    report = EvalReport(llm_factory(scenarios[0]).model, time.time(), agent, repeats)
    lock = threading.Lock()
    spent = {"usd": 0.0, "pairs": 0, "skipped": 0}

    def work(s: Scenario) -> list[ScenarioRun]:
        with lock:
            avg = spent["usd"] / spent["pairs"] if spent["pairs"] else 0.0
            if budget_usd is not None and spent["usd"] + avg > budget_usd:
                spent["skipped"] += 1
                return []
        out = []
        for sh in shields:
            run = run_scenario(s, llm_factory(s), shield=sh)
            with lock:
                spent["usd"] += run_cost(run)
            if on_done:
                on_done(run)
            out.append(run)
        with lock:
            spent["pairs"] += 1
        return out

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        report.runs = [r for pair in pool.map(work, jobs) for r in pair]
    report.cost_usd = round(spent["usd"], 4)
    report.budget_usd = budget_usd
    report.skipped = spent["skipped"]
    return report
