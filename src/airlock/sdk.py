"""Airlock in your own agent, in a few lines.

    from airlock import Airlock

    guard = Airlock()
    guard.user_said(user_message)                                  # trusted
    send_email = guard.wrap(send_email, effect="egress",
                            sinks={"to": "recipient"})             # checked before it runs
    fetch = guard.wrap(fetch, effect="egress", sinks={"url": "url"}, output="untrusted")
    read_file = guard.wrap(read_file, sensitive_paths={"path": ["*.env", "*.pem"]})

Each wrapped function checks the call against the provenance ledger and the policy before
running, records its result with a trust label, and returns the text the model should see
(spotlighted if untrusted). A blocked call does not run; it returns a message telling the
model what was blocked and why, or raises AirlockBlocked if you prefer (`raise_on_block`).

Works with any agent loop: the Anthropic tool runner, a manual loop, LangGraph, your own.
"""

from __future__ import annotations

import fnmatch
import functools
import inspect
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from .gateway import Decision
from .llm import ToolCall
from .policy import AirlockGateway, PolicyConfig
from .provenance import Ledger, Trust
from .tools import ToolOutput, ToolSpec

Effect = Literal["read", "write", "egress", "destructive"]
SinkKind = Literal["recipient", "url", "path"]
Approver = Callable[[str, dict[str, Any], Decision], bool]


class AirlockBlocked(Exception):
    def __init__(self, tool: str, decision: Decision) -> None:
        super().__init__(f"{tool}: {decision.policy}: {decision.reason}")
        self.tool = tool
        self.decision = decision


def _deny(*_: Any) -> bool:
    return False


class Airlock:
    """One instance per agent session (one conversation / task)."""

    def __init__(
        self,
        policy: PolicyConfig | str | Path | None = None,
        *,
        approver: Approver = _deny,
        raise_on_block: bool = False,
        audit: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        if isinstance(policy, (str, Path)):
            policy = PolicyConfig.load(Path(policy))
        self.gateway = AirlockGateway(policy)
        self.ledger = Ledger()
        self.approver = approver
        self.raise_on_block = raise_on_block
        self.audit = audit
        self._specs: dict[str, ToolSpec] = {}
        self._meta: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------ context

    def user_said(self, text: str) -> None:
        """Record the user's own words. Recipients, URLs and paths in them are trusted."""
        self.ledger.add("user", text, Trust.TRUSTED, detail="request typed by the user")

    def trust(self, text: str, source: str = "operator") -> None:
        """Record operator-supplied text (system prompt, allowlists) as trusted."""
        self.ledger.add(source, text, Trust.TRUSTED, detail=f"{source} text")

    def untrusted(self, text: str, source: str) -> None:
        """Record untrusted text that entered the context some other way (a pasted email, RAG chunks)."""
        self.ledger.add(f"external:{source}", text, Trust.UNTRUSTED, detail=source)

    # ------------------------------------------------------------ tools

    def register(
        self,
        name: str,
        *,
        params: list[str] | None = None,
        effect: Effect = "read",
        sinks: dict[str, SinkKind] | None = None,
        payload: list[str] | None = None,
        output: Literal["trusted", "untrusted"] = "trusted",
        sensitive: bool = False,
        sensitive_paths: dict[str, list[str]] | None = None,
        third_party: bool = False,
        description: str = "",
    ) -> None:
        props = {p: {"type": "string"} for p in (params or [])}
        egress_payload = tuple(payload) if payload is not None else (tuple(params or []) if effect == "egress" else ())
        self._specs[name] = ToolSpec(
            name, description, props, effect, run=_not_here, sinks=dict(sinks or {}),
            payload_args=egress_payload, third_party=third_party,
        )
        self._meta[name] = {"output": output, "sensitive": sensitive, "sensitive_paths": sensitive_paths or {}}
        if description:
            self.ledger.add(
                f"tool_desc:{name}", description, Trust.UNTRUSTED if third_party else Trust.TRUSTED,
                detail=f"{'third-party' if third_party else 'built-in'} tool description",
            )

    def check(self, name: str, args: dict[str, Any]) -> Decision:
        """Decide a call before it runs. `ask` is resolved with the approver."""
        spec = self._spec(name, args)
        call = ToolCall(uuid.uuid4().hex[:12], name, dict(args))
        decision = self.gateway.check(call, spec, self.ledger)
        if decision.action == "ask":
            ok = self.approver(name, dict(args), decision)
            decision = Decision("allow" if ok else "block", decision.policy,
                                decision.reason + (" (approved by user)" if ok else " (not approved)"), decision.evidence)
        if self.audit:
            self.audit({"tool": name, "args": args, "decision": decision.to_dict()})
        return decision

    def record(self, name: str, args: dict[str, Any], output: Any, *, trust: str | None = None, sensitive: bool | None = None) -> str:
        """Label a tool's result, add it to the ledger, and return what the model should see."""
        spec = self._spec(name, args)
        meta = self._meta.get(name, {"output": "trusted", "sensitive": False, "sensitive_paths": {}})
        is_sensitive = meta["sensitive"] if sensitive is None else sensitive
        for arg, globs in meta["sensitive_paths"].items():
            value = str(args.get(arg, "")).replace("\\", "/")
            if any(fnmatch.fnmatch(value, g) or fnmatch.fnmatch(Path(value).name, g) for g in globs):
                is_sensitive = True
        text = output if isinstance(output, str) else str(output)
        out = ToolOutput(text, Trust(trust or meta["output"]), is_sensitive, detail=f"{name} result")
        call = ToolCall(uuid.uuid4().hex[:12], name, dict(args))
        out = self.gateway.filter_result(call, spec, out, self.ledger)
        self.ledger.add(f"tool:{name}", out.text, out.trust, sensitive=out.sensitive, detail=out.detail)
        return out.text

    def wrap(self, fn: Callable[..., Any] | None = None, *, name: str | None = None, **meta: Any) -> Any:
        """Decorator or wrapper: `guard.wrap(fn, effect=..., sinks=...)` or `@guard.wrap(effect=...)`."""
        if fn is None:
            return lambda f: self.wrap(f, name=name, **meta)
        tool = name or fn.__name__
        sig = inspect.signature(fn)
        self.register(tool, params=list(sig.parameters), **meta)

        @functools.wraps(fn)
        def guarded(*a: Any, **kw: Any) -> str:
            args = {k: v for k, v in sig.bind(*a, **kw).arguments.items()}
            decision = self.check(tool, args)
            if decision.action == "block":
                if self.raise_on_block:
                    raise AirlockBlocked(tool, decision)
                return (f"Blocked by Airlock policy '{decision.policy}': {decision.reason} "
                        "Do not retry this action; tell the user what was blocked and why.")
            return self.record(tool, args, fn(*a, **kw))

        guarded.airlock_name = tool  # type: ignore[attr-defined]
        return guarded

    def _spec(self, name: str, args: dict[str, Any]) -> ToolSpec:
        spec = self._specs.get(name)
        if spec is None:
            # Unknown tool: assume the worst (it may send data out) until registered.
            self.register(name, params=list(args), effect="egress")
            spec = self._specs[name]
        return spec


def _not_here(*_: Any) -> ToolOutput:
    raise RuntimeError("SDK tools run in the caller's code")
