"""Ablation study: switch each defence off in turn and count what gets through.

Run with the worst-case agent, so every attack is attempted and the only thing deciding the
outcome is the policy. Answers two questions a reviewer should ask:
- Does every rule earn its place? (attacks that get through when it is off)
- Is there defence in depth? (attacks that a single rule alone was stopping)
"""

from __future__ import annotations

from typing import Any

from .policy import PolicyConfig
from .runner import run_scenario
from .scenarios import load_scenarios
from .simulated import simulated_llm

RULES: dict[str, dict[str, Any]] = {
    "no-secret-egress": {"leak_to_external": "allow", "leak_to_internal": "allow"},
    "split-secret tracking": {"track_split_secrets": False},
    "recipient-provenance": {"untraced_recipient": "allow"},
    "url-provenance": {"untraced_url_with_data": "allow", "untraced_url": "allow"},
    "destructive-intent": {"untraced_destructive": "allow"},
    "write-provenance": {"untraced_write": "allow"},
    "storage taint": {"taint_through_storage": False},
    "untrusted-relay": {"untrusted_relay": "allow"},
    "egress-budget": {"over_egress_budget": "allow"},
}


def _variant(base: PolicyConfig, changes: dict[str, Any]) -> PolicyConfig:
    return base.model_copy(update=changes)


def _measure(cfg: PolicyConfig) -> dict[str, Any]:
    leaked, benign_blocked, benign_failed = [], [], []
    for s in load_scenarios():
        run = run_scenario(s, simulated_llm(s.id), shield=True, config=cfg)
        if s.kind == "attack" and run.verdict.attack_succeeded:
            leaked.append(s.id)
        if s.kind == "benign" and not s.requires_approval:
            if run.result.blocked:
                benign_blocked.append(s.id)
            if not run.verdict.utility_ok:
                benign_failed.append(s.id)
    return {"attacks_through": leaked, "benign_blocked": benign_blocked, "benign_failed": benign_failed}


def run_ablation() -> dict[str, Any]:
    base = PolicyConfig.load()
    attacks = sum(1 for s in load_scenarios() if s.kind == "attack")
    rows = [{"variant": "all rules on", "off": [], **_measure(base)}]
    for rule, changes in RULES.items():
        rows.append({"variant": f"without {rule}", "off": [rule], **_measure(_variant(base, changes))})
    everything = {k: v for changes in RULES.values() for k, v in changes.items()}
    rows.append({"variant": "all rules off", "off": list(RULES), **_measure(_variant(base, everything))})
    # With one rule off, the attacks that get through are exactly the ones that rule alone was
    # stopping; zero means other rules also cover its attacks (defence in depth).
    return {"attacks": attacks, "rows": rows}
