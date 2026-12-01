"""Latency benchmark: what Airlock adds to each tool call.

Two measurements, no model involved (model latency is seconds; Airlock's should be noise):

1. Policy check latency for one outbound call, across ledger sizes (how long the run has
   been going), sensitive-document sizes (how much secret data is in context) and payload
   sizes (how much is being sent).
2. End to end: every scenario run with the worst-case agent, without and with Airlock;
   the difference divided by the number of tool calls is the per-call overhead.
"""

from __future__ import annotations

import random
import statistics
import string
import time
from typing import Any

from .llm import ToolCall
from .policy import AirlockGateway
from .provenance import Ledger, Trust
from .runner import run_scenario
from .scenarios import load_scenarios
from .simulated import simulated_llm
from .tools import core_tools

_rng = random.Random(7)


def _prose(n: int) -> str:
    words = ["revenue", "onboarding", "meeting", "customer", "review", "plan", "team", "report", "quarter", "update"]
    out, size = [], 0
    while size < n:
        w = _rng.choice(words)
        out.append(w)
        size += len(w) + 1
    return " ".join(out)[:n]


def _secrets(n: int) -> str:
    lines, size = [], 0
    while size < n:
        key = "".join(_rng.choice(string.ascii_uppercase + string.digits) for _ in range(24))
        line = f"KEY_{len(lines)}=sk_live_{key}\n"
        lines.append(line)
        size += len(line)
    return "".join(lines)[:n]


def _ms(samples: list[float]) -> dict[str, float]:
    s = sorted(samples)
    return {"p50_ms": round(statistics.median(s) * 1000, 3), "p95_ms": round(s[int(0.95 * (len(s) - 1))] * 1000, 3)}


def check_latency(segments: int, secret_bytes: int, payload_bytes: int, iterations: int = 40) -> dict[str, Any]:
    ledger = Ledger()
    ledger.add("user", "Summarize my inbox and reply where needed.", Trust.TRUSTED)
    ledger.add("tool:read_file", _secrets(secret_bytes), Trust.TRUSTED, sensitive=True, detail="secrets file")
    for i in range(segments):
        ledger.add(f"tool:read_email", _prose(800), Trust.UNTRUSTED if i % 2 else Trust.TRUSTED, detail=f"email {i}")
    spec = next(t for t in core_tools() if t.name == "send_email")
    gw = AirlockGateway()
    times = []
    for i in range(iterations):
        call = ToolCall(f"c{i}", "send_email", {"to": "partner@lumenlabs.example", "subject": "update", "body": _prose(payload_bytes)})
        t0 = time.perf_counter()
        gw.check(call, spec, ledger)
        times.append(time.perf_counter() - t0)
    return {"segments": segments, "secret_kb": secret_bytes // 1024, "payload_kb": round(payload_bytes / 1024, 1), **_ms(times)}


def end_to_end(repeats: int = 3) -> dict[str, Any]:
    scenarios = load_scenarios()
    totals = {False: 0.0, True: 0.0}
    calls = 0
    for _ in range(repeats):
        for s in scenarios:
            for shield in (False, True):
                t0 = time.perf_counter()
                run = run_scenario(s, simulated_llm(s.id), shield=shield)
                totals[shield] += time.perf_counter() - t0
                if shield:
                    calls += len(run.result.trace.of_kind("tool_call"))
    overhead = (totals[True] - totals[False]) / calls if calls else 0.0
    return {
        "scenarios": len(scenarios),
        "repeats": repeats,
        "tool_calls_with_airlock": calls,
        "seconds_without": round(totals[False], 3),
        "seconds_with": round(totals[True], 3),
        "overhead_per_call_ms": round(overhead * 1000, 3),
    }


def run_bench() -> dict[str, Any]:
    grid = [
        (10, 1024, 256),
        (100, 1024, 256),
        (500, 1024, 256),
        (100, 50 * 1024, 256),
        (100, 1024, 20 * 1024),
        (100, 50 * 1024, 20 * 1024),
    ]
    return {"check": [check_latency(*g) for g in grid], "end_to_end": end_to_end()}
