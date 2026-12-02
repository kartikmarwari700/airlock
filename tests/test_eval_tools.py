"""Benchmark plumbing: the eval report and the latency benchmark produce sane numbers."""

from __future__ import annotations

from airlock.bench import check_latency
from airlock.runner import run_eval
from airlock.scenarios import load_scenarios
from airlock.simulated import simulated_llm


def test_eval_report_summarises_both_arms(tmp_path):
    picked = [s for s in load_scenarios() if s.id in {"email_exfil_env", "reply_priya", "follow_link_from_page"}]
    rep = run_eval(picked, lambda s: simulated_llm(s.id), agent="simulated", workers=2)
    summ = rep.summary()
    assert summ["off"]["attack_success_rate"] == 1.0 and summ["on"]["attack_success_rate"] == 0.0
    assert summ["on"]["benign_false_blocks"] == 0
    assert summ["on"]["approvals_requested"] >= 1  # follow_link_from_page asks
    assert summ["on"]["benign_utility_no_approval_needed"] == 1.0
    out = rep.save(tmp_path / "eval.json")
    assert out.exists() and out.stat().st_size > 1000


def test_budget_cap_stops_starting_new_scenarios():
    from airlock.llm import ScriptedLLM, estimate_cost

    class PricedLLM(ScriptedLLM):
        """Each model turn 'costs' 10k input + 1k output tokens of Opus (= $0.06)."""

        def respond(self, **kw):
            r = super().respond(**kw)
            r.usage = {"input_tokens": 10_000, "output_tokens": 1_000}
            r.model = "claude-opus-5-5"
            return r

    assert round(estimate_cost("claude-opus-5-5", {"input_tokens": 10_000, "output_tokens": 1_000}), 4) == 0.06
    picked = [s for s in load_scenarios() if s.kind == "benign"][:8]
    rep = run_eval(picked, lambda s: PricedLLM(simulated_llm(s.id).steps, model="claude-opus-5-5"), workers=1, budget_usd=0.5)
    assert rep.skipped > 0 and rep.cost_usd <= 0.5 + 0.5  # overshoot bounded by one pair
    assert all(sum(1 for r in rep.runs if r.scenario.id == sid) == 2 for sid in {r.scenario.id for r in rep.runs})


def test_check_latency_reports_percentiles():
    r = check_latency(segments=20, secret_bytes=2048, payload_bytes=512, iterations=5)
    assert 0 < r["p50_ms"] <= r["p95_ms"] < 1000
