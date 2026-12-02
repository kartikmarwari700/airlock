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


def test_check_latency_reports_percentiles():
    r = check_latency(segments=20, secret_bytes=2048, payload_bytes=512, iterations=5)
    assert 0 < r["p50_ms"] <= r["p95_ms"] < 1000
