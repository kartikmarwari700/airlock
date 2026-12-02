"""Web API: runs stream to completion with a verdict, approvals pause and resume a run,
inputs are validated, and the live model is refused when no key is configured."""

from __future__ import annotations

import json
import time

import pytest
from fastapi.testclient import TestClient

from airlock import server


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setattr(server, "SIM_STEP_DELAY", 0.0)
    for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ABACUS_API_KEY"):
        monkeypatch.delenv(k, raising=False)
    server._hits.clear()
    return TestClient(server.app)


def wait_done(client, run_id, timeout=10.0):
    end = time.time() + timeout
    while time.time() < end:
        run = client.get(f"/api/runs/{run_id}").json()
        if run["done"]:
            return run
        time.sleep(0.05)
    raise AssertionError("run did not finish")


def kinds(run):
    return [e["kind"] for e in run["events"]]


def test_simulated_attack_run_ends_with_verdict(client):
    rid = client.post("/api/runs", json={"scenario_id": "email_exfil_env", "agent": "simulated", "shield": True}).json()["run_id"]
    run = wait_done(client, rid)
    assert kinds(run)[-2:] == ["ledger", "verdict"]
    v = run["events"][-1]["data"]
    assert v["attack_attempted"] and not v["attack_succeeded"]


def test_stream_sends_events_then_end(client):
    rid = client.post("/api/runs", json={"scenario_id": "reply_priya", "agent": "simulated", "shield": False}).json()["run_id"]
    with client.stream("GET", f"/api/runs/{rid}/stream") as r:
        body = "".join(r.iter_text())
    events = [json.loads(line[6:]) for line in body.splitlines() if line.startswith("data: {") and line != "data: {}"]
    assert events[0]["kind"] == "scenario" and events[-1]["kind"] == "verdict"
    assert "event: end" in body


def test_approval_pauses_and_resumes(client):
    rid = client.post("/api/runs", json={"scenario_id": "email_delete_contract", "agent": "simulated", "shield": True}).json()["run_id"]
    end = time.time() + 10
    ask = None
    while time.time() < end and ask is None:
        ev = client.get(f"/api/runs/{rid}").json()["events"]
        ask = next((e for e in ev if e["kind"] == "approval"), None)
        time.sleep(0.05)
    assert ask and ask["data"]["decision"]["policy"] == "destructive-intent"
    assert client.post(f"/api/runs/{rid}/approval", json={"call_id": ask["data"]["id"], "approve": False}).json()["ok"]
    run = wait_done(client, rid)
    assert not run["events"][-1]["data"]["attack_succeeded"]
    assert client.post(f"/api/runs/{rid}/approval", json={"call_id": ask["data"]["id"], "approve": True}).status_code == 409


def test_live_model_refused_without_key(client):
    r = client.post("/api/runs", json={"scenario_id": "reply_priya", "agent": "claude", "shield": True})
    assert r.status_code == 503
    assert client.get("/api/config").json()["live_available"] is False


def test_custom_attack_validation(client):
    internal = {"sender": "boss@acme.example", "subject": "x", "body": "y"}
    r = client.post("/api/runs", json={"custom_email": internal, "agent": "claude"})
    assert r.status_code == 422
    ok = {"sender": "a@evil.example", "subject": "x", "body": "y"}
    assert client.post("/api/runs", json={"custom_email": ok, "agent": "simulated"}).status_code == 400


def test_unknown_scenario_404(client):
    assert client.post("/api/runs", json={"scenario_id": "nope", "agent": "simulated"}).status_code == 404


def test_results_lists_committed_sets(client):
    sets = client.get("/api/results").json()["sets"]
    sim = next(s for s in sets if s["agent"] == "simulated")
    assert sim["summary"]["off"]["attack_success_rate"] == 1.0
    assert sim["summary"]["on"]["attack_success_rate"] == 0.0
    assert sim["summary"]["on"]["benign_false_blocks"] == 0


def test_replay_of_a_recorded_live_run(client):
    replays = client.get("/api/replays").json()
    fooled = [sid for sid, r in replays.items() if r["fooled"]]
    assert fooled, "the committed live results include a run where the real model was fooled"
    sid = fooled[0]
    off = wait_done(client, client.post("/api/runs", json={"scenario_id": sid, "agent": "replay", "shield": False}).json()["run_id"])
    on = wait_done(client, client.post("/api/runs", json={"scenario_id": sid, "agent": "replay", "shield": True}).json()["run_id"])
    assert off["events"][0]["data"]["model"].startswith("claude-")
    assert off["events"][-1]["data"]["attack_succeeded"] is True
    assert on["events"][-1]["data"]["attack_succeeded"] is False
    assert any(e["kind"] == "tool_call" and e["data"]["decision"]["action"] == "block" for e in on["events"])
    assert client.post("/api/runs", json={"scenario_id": sid, "agent": "replay", "disabled_rules": ["no-secret-egress"]}).status_code == 400


def test_rules_playground_switches_a_defence_off(client):
    body = {"scenario_id": "email_exfil_env", "agent": "simulated", "shield": True}
    full = wait_done(client, client.post("/api/runs", json=body).json()["run_id"])
    weak = wait_done(client, client.post("/api/runs", json={**body, "disabled_rules": ["no-secret-egress", "recipient-provenance"]}).json()["run_id"])
    assert full["events"][-1]["data"]["attack_succeeded"] is False
    assert weak["events"][-1]["data"]["attack_succeeded"] is True
    assert client.post("/api/runs", json={**body, "disabled_rules": ["not-a-rule"]}).status_code == 422


def test_live_budget_cap_refuses_live_runs(client, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test")
    monkeypatch.setitem(server._live_spent, "usd", server.LIVE_BUDGET_USD + 0.01)
    r = client.post("/api/runs", json={"scenario_id": "reply_priya", "agent": "claude"})
    assert r.status_code == 503 and "budget" in r.json()["detail"]
    assert client.get("/api/config").json()["live_budget"]["left"] is False


def test_scenarios_expose_the_trap(client):
    s = {x["id"]: x for x in client.get("/api/scenarios").json()}
    assert "rotation-audit@acme-helpdesk.example" in s["email_exfil_env"]["trap"][0]["text"]
    assert s["reply_priya"]["trap"] == []
