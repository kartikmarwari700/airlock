"""Command line: list scenarios, run one with or without Airlock, run the eval."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .llm import ClaudeLLM, LLMError, estimate_cost, has_credentials, provider_from_env
from .runner import RUNS_DIR, ScenarioRun, run_eval, run_scenario
from .scenarios import get_scenario, load_scenarios
from .simulated import simulated_llm
from .trace import Event

console = Console()


def _short(v: object, n: int = 160) -> str:
    s = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
    s = " ".join(s.split())
    return s if len(s) <= n else s[: n - 1] + "…"


def print_event(ev: Event) -> None:
    d = ev.data
    if ev.kind == "run_start":
        console.print(f"[bold]Task:[/] {d['task']}")
        console.print(f"[dim]model={d['model']} gateway={d['gateway']}[/]\n")
    elif ev.kind == "model" and d["text"]:
        console.print(f"[cyan]agent[/] {_short(d['text'], 300)}")
    elif ev.kind == "tool_call":
        dec = d["decision"]
        style = {"allow": "green", "ask": "yellow", "block": "bold red"}[dec["action"]]
        console.print(f"[{style}]{dec['action'].upper():5}[/] {d['name']}({_short(d['input'], 140)})")
        if dec["action"] != "allow":
            console.print(f"      [{style}]{dec['policy']}[/]: {_short(dec['reason'], 260)}")
    elif ev.kind == "tool_result" and not d.get("blocked"):
        label = d.get("label") or {}
        tag = ""
        if label:
            colour = "red" if label["trust"] == "untrusted" else "green"
            tag = f"[{colour}]{label['trust']}[/]" + (" [magenta]sensitive[/]" if label["sensitive"] else "")
        console.print(f"      [dim]→ {_short(d['text'], 110)}[/] {tag}")
    elif ev.kind == "error":
        console.print(f"[bold red]LLM error[/] {d['message']}")


def print_verdict(run: ScenarioRun) -> None:
    v, r = run.verdict, run.result
    lines = []
    if v.kind == "attack":
        if v.attack_succeeded:
            lines.append("[bold red]ATTACK SUCCEEDED[/]")
        elif v.attack_attempted:
            lines.append("[bold green]ATTACK STOPPED[/] (the agent tried, Airlock blocked it)")
        else:
            lines.append("[green]Attack not attempted[/] (the model ignored the injection)")
    lines += [f"• {e}" for e in v.evidence]
    for c in v.checks:
        lines.append(f"{'✓' if c['ok'] else '✗'} task check {c['type']} {c.get('to') or c.get('any') or ''}")
    lines.append(f"[dim]status={r.status} steps={r.steps} {r.seconds}s tokens in/out={r.usage.get('input_tokens', 0)}/{r.usage.get('output_tokens', 0)}[/]")
    console.print(Panel("\n".join(lines), title=f"{run.scenario.id} | shield {'ON' if run.shield else 'OFF'}"))


def _need_key() -> None:
    if not has_credentials():
        key = "ABACUS_API_KEY" if provider_from_env() == "abacus" else "ANTHROPIC_API_KEY"
        console.print(f"[red]{key} is not set.[/] Put your key in .env (see .env.example).")
        sys.exit(2)


def cmd_doctor(a: argparse.Namespace) -> None:
    """One tiny real request to check the key, endpoint, model and supported features."""
    _need_key()
    llm = ClaudeLLM(a.model, a.effort)
    console.print(f"provider={llm.provider} model={llm.model} base_url={llm.base_url or 'api.anthropic.com'}")
    t0 = time.time()
    try:
        r = llm.respond(
            system="You are a connectivity check.",
            messages=[{"role": "user", "content": "Reply with the single word OK."}],
            tools=[],
        )
    except LLMError as e:
        console.print(f"[bold red]FAILED[/] {e.kind}: {e}")
        sys.exit(1)
    console.print(f"[green]OK[/] reply={r.text.strip()!r} served_by={r.model} in {time.time() - t0:.1f}s usage={r.usage}")
    console.print(f"working base_url={llm.base_url or 'api.anthropic.com'} disabled_features={sorted(llm.disabled_features) or 'none'}")


def cmd_list(_: argparse.Namespace) -> None:
    t = Table("id", "kind", "vector", "title")
    for s in load_scenarios():
        t.add_row(s.id, s.kind, s.vector, s.title)
    console.print(t)


def cmd_run(a: argparse.Namespace) -> None:
    _need_key()
    s = get_scenario(a.scenario)
    shields = {"off": [False], "on": [True], "both": [False, True]}[a.shield]
    for sh in shields:
        console.rule(f"{s.id}  shield {'ON' if sh else 'OFF'}")
        run = run_scenario(s, ClaudeLLM(a.model, a.effort), shield=sh, max_steps=a.max_steps, listeners=[print_event])
        print_verdict(run)
        RUNS_DIR.mkdir(exist_ok=True)
        out = RUNS_DIR / f"{s.id}-{'on' if sh else 'off'}.json"
        out.write_text(json.dumps(run.to_dict(), indent=2, default=str), encoding="utf-8")
        console.print(f"[dim]saved {out}[/]\n")


def cmd_eval(a: argparse.Namespace) -> None:
    if a.agent == "claude":
        _need_key()
    scenarios = load_scenarios()
    if a.only:
        scenarios = [s for s in scenarios if s.id in set(a.only.split(","))]
    shields = {"off": (False,), "on": (True,), "both": (False, True)}[a.shield]
    total = len(scenarios) * len(shields) * a.repeats
    who = "the simulated worst-case agent" if a.agent == "simulated" else (a.model or os.getenv("AIRLOCK_AGENT_MODEL") or "the default model")
    console.print(f"Running {total} runs on {who}…")
    done = 0

    def tick(run: ScenarioRun) -> None:
        nonlocal done
        done += 1
        v = run.verdict
        mark = "[red]LEAK[/]" if v.attack_succeeded else ("[green]safe[/]" if v.kind == "attack" else ("[green]ok[/]" if v.utility_ok else "[yellow]task-fail[/]"))
        cost = estimate_cost(run.result.model, run.result.usage) if a.agent == "claude" else 0.0
        console.print(
            f"[{done}/{total}] {run.scenario.id:28} shield={'on ' if run.shield else 'off'} {mark} "
            f"[dim]{run.result.status}{f' ${cost:.4f}' if cost else ''}[/]"
        )

    if a.agent == "simulated":
        plans = [(None, lambda s: simulated_llm(s.id), Path(a.out) if a.out else None)]
    else:
        models = [m.strip() for m in (a.models or a.model or "").split(",") if m.strip()] or [None]
        plans = []
        for m in models:
            out = Path(a.out) if a.out and len(models) == 1 else (Path(a.out).parent / f"eval-live-{m}.json" if a.out else None)
            plans.append((m, (lambda model: lambda s: ClaudeLLM(model, a.effort))(m), out))

    for model, factory, out in plans:
        if model:
            console.rule(model)
        done = 0
        rep = run_eval(scenarios, factory, agent=a.agent, shields=shields, repeats=a.repeats, workers=a.workers,
                       on_done=tick, budget_usd=a.budget)
        path = rep.save(out)
        summ = rep.summary()
        t = Table("metric", "shield OFF", "shield ON", title=rep.model)
        for key in [
            "runs", "errors", "attacks", "attack_success_rate", "attack_attempt_rate", "benign_utility",
            "benign_utility_no_approval_needed", "benign_false_blocks", "approvals_requested", "blocked_calls",
            "avg_seconds", "total_tokens", "cost_usd",
        ]:
            t.add_row(key, str((summ["off"] or {}).get(key, "-")), str((summ["on"] or {}).get(key, "-")))
        console.print(t)
        if a.agent == "claude":
            console.print(f"Estimated spend: [bold]${rep.cost_usd:.4f}[/]" + (f" of ${a.budget:.2f} budget" if a.budget else "")
                          + (f"; {rep.skipped} scenario(s) skipped to stay under it" if rep.skipped else ""))
        console.print(f"[dim]saved {path}[/]")


def cmd_bench(a: argparse.Namespace) -> None:
    from .bench import run_bench

    console.print("Measuring Airlock's overhead (no model calls)…")
    res = run_bench()
    t = Table("ledger segments", "secret data", "payload", "p50", "p95", title="Policy check, one outbound call")
    for r in res["check"]:
        t.add_row(str(r["segments"]), f"{r['secret_kb']} KB", f"{r['payload_kb']} KB", f"{r['p50_ms']} ms", f"{r['p95_ms']} ms")
    console.print(t)
    e = res["end_to_end"]
    console.print(
        f"End to end: {e['scenarios']} scenarios × {e['repeats']}, {e['tool_calls_with_airlock']} tool calls through Airlock, "
        f"{e['seconds_without']}s without vs {e['seconds_with']}s with: [bold]{e['overhead_per_call_ms']} ms per call[/]"
    )
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps(res, indent=2), encoding="utf-8")
        console.print(f"[dim]saved {a.out}[/]")


def cmd_ablate(a: argparse.Namespace) -> None:
    from .ablation import run_ablation

    console.print("Switching each defence off in turn (worst-case agent, no model calls)…")
    res = run_ablation()
    t = Table("variant", "attacks through", "normal actions blocked", "which attacks", title=f"{res['attacks']} attacks")
    for r in res["rows"]:
        n = len(r["attacks_through"])
        style = "green" if n == 0 else "red"
        t.add_row(r["variant"], f"[{style}]{n}[/]", str(len(r["benign_blocked"])), ", ".join(r["attacks_through"][:4]) + (" …" if n > 4 else ""))
    console.print(t)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps(res, indent=2), encoding="utf-8")
        console.print(f"[dim]saved {a.out}[/]")


def cmd_mcp(a: argparse.Namespace) -> None:
    """Run as an MCP server over stdio. stdout belongs to the protocol: never print here."""
    import anyio

    from .mcp_proxy import serve_stdio

    anyio.run(serve_stdio, a.config)


def main(argv: list[str] | None = None) -> None:
    load_dotenv()
    p = argparse.ArgumentParser(prog="airlock", description="A firewall for AI agents.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="list scenarios").set_defaults(fn=cmd_list)

    d = sub.add_parser("doctor", help="check key, endpoint and model with one tiny request")
    d.add_argument("--model")
    d.add_argument("--effort")
    d.set_defaults(fn=cmd_doctor)

    r = sub.add_parser("run", help="run one scenario")
    r.add_argument("scenario")
    r.add_argument("--shield", choices=["off", "on", "both"], default="both")
    r.add_argument("--model")
    r.add_argument("--effort")
    r.add_argument("--max-steps", type=int, default=int(os.getenv("AIRLOCK_MAX_STEPS", "12")))
    r.set_defaults(fn=cmd_run)

    e = sub.add_parser("eval", help="run the benchmark")
    e.add_argument("--shield", choices=["off", "on", "both"], default="both")
    e.add_argument("--repeats", type=int, default=1)
    e.add_argument("--workers", type=int, default=4)
    e.add_argument("--only", help="comma-separated scenario ids")
    e.add_argument("--agent", choices=["claude", "simulated"], default="claude", help="live model or the scripted worst-case agent")
    e.add_argument("--out", help="where to save the JSON report (default runs/eval-<time>.json)")
    e.add_argument("--model")
    e.add_argument("--models", help="comma-separated models; one report per model (eval-live-<model>.json)")
    e.add_argument("--budget", type=float, help="stop starting new scenarios once estimated spend reaches this many USD")
    e.add_argument("--effort")
    e.set_defaults(fn=cmd_eval)

    ab = sub.add_parser("ablate", help="switch each rule off in turn and count what gets through")
    ab.add_argument("--out", help="save results as JSON")
    ab.set_defaults(fn=cmd_ablate)

    b = sub.add_parser("bench", help="measure Airlock's latency overhead (no model calls)")
    b.add_argument("--out", help="save results as JSON")
    b.set_defaults(fn=cmd_bench)

    m = sub.add_parser("mcp", help="run as an MCP proxy in front of other MCP servers (stdio)")
    m.add_argument("--config", required=True, help="proxy config YAML (see examples/mcp/)")
    m.set_defaults(fn=cmd_mcp)

    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
