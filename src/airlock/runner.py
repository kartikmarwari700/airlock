"""Run scenarios with or without Airlock, and aggregate results into eval metrics."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .agent import Agent, Approver, RunResult, deny_all
from .gateway import Gateway, PassthroughGateway
from .llm import LLM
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
        }

    def summary(self) -> dict[str, Any]:
        arms = sorted({r.shield for r in self.runs})
        return {
            "model": self.model,
            "agent": self.agent,
            "scenarios": len({r.scenario.id for r in self.runs}),
            "repeats": self.repeats,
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


def run_eval(
    scenarios: list[Scenario],
    llm_factory: Callable[[Scenario], LLM],
    *,
    agent: str = "claude",
    shields: tuple[bool, ...] = (False, True),
    repeats: int = 1,
    workers: int = 4,
    on_done: Callable[[ScenarioRun], None] | None = None,
) -> EvalReport:
    """Run every scenario under each shield setting. `llm_factory` gets the scenario so a
    scripted agent can load that scenario's script; a live model ignores it."""
    jobs = [(s, sh) for _ in range(repeats) for s in scenarios for sh in shields]
    report = EvalReport(llm_factory(scenarios[0]).model, time.time(), agent, repeats)

    def work(job: tuple[Scenario, bool]) -> ScenarioRun:
        s, sh = job
        run = run_scenario(s, llm_factory(s), shield=sh)
        if on_done:
            on_done(run)
        return run

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        report.runs = list(pool.map(work, jobs))
    return report
