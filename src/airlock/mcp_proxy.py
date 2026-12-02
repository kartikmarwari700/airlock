"""Airlock as an MCP proxy: put it between any MCP client (Claude Code, Claude Desktop, your own
agent) and the MCP servers it uses. One config change, no code change in the agent.

    MCP client  <-- stdio -->  airlock mcp  <-- stdio -->  upstream MCP servers

Airlock starts the upstream servers, re-exports their tools, and runs every call through the
same provenance ledger and policy engine as the demo agent:

- tool descriptions from third-party servers are untrusted input (tool poisoning)
- tool results are labelled trusted/untrusted per server or tool, and sensitive when the
  path argument matches a sensitive glob or the text looks like a secret
- untrusted results are spotlighted before the model sees them
- "ask" decisions are sent to the user through MCP elicitation; a client without elicitation
  support gets a clear denial instead
- every decision is appended to a JSONL audit log

The proxy never sees the user's chat, so "the user named this recipient" cannot be checked
the way the demo agent does. Operators list values they trust (`trusted_values`), and anything
else that needs the user's say-so goes to an elicitation prompt.
"""

from __future__ import annotations

import fnmatch
import json
import re
import sys
import time
import uuid
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field

from . import __version__
from .gateway import Decision
from .llm import ToolCall
from .policy import AirlockGateway, PolicyConfig
from .provenance import Ledger, Trust
from .tools import ToolOutput, ToolSpec

TrustLevel = Literal["trusted", "untrusted"]
Effect = Literal["read", "write", "egress", "destructive"]
Approver = Callable[[ToolCall, Decision], Awaitable[bool]]

DEFAULT_SECRET_PATTERNS = [
    r"AKIA[0-9A-Z]{16}",                                   # AWS access key id
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----",                 # PEM private keys
    r"\bsk-[A-Za-z0-9_-]{20,}",                            # common API key prefix
    r"\bgh[pousr]_[A-Za-z0-9]{30,}",                       # GitHub tokens
    r"\bxox[abprs]-[A-Za-z0-9-]{10,}",                     # Slack tokens
    r"[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s@]{6,}@",          # credentials inside a URL
    r"(?i)\b(api[_-]?key|secret|password|passwd|token)\s*[=:]\s*\S{8,}",
]


class ToolMeta(BaseModel):
    effect: Effect = "read"
    sinks: dict[str, Literal["recipient", "url", "path"]] = Field(default_factory=dict)
    payload_args: list[str] | None = None  # default: every argument for egress tools
    trust: TrustLevel | None = None  # overrides the upstream's output trust
    sensitive: bool = False  # outputs are always sensitive
    sensitive_paths: dict[str, list[str]] = Field(default_factory=dict)  # {arg: [glob, ...]}


class Upstream(BaseModel):
    name: str
    command: str
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] | None = None
    cwd: str | None = None
    trust: TrustLevel = "untrusted"  # trust of this server's tool outputs
    third_party: bool = False  # its tool descriptions are untrusted (tool poisoning)
    prefix: bool = False  # expose tools as "<name>__<tool>"
    default_effect: Effect = "egress"  # unlisted tools: assume they send data out
    tools: dict[str, ToolMeta] = Field(default_factory=dict)


class ProxyConfig(BaseModel):
    upstreams: list[Upstream]
    trusted_values: list[str] = Field(default_factory=list)
    secret_patterns: list[str] = Field(default_factory=lambda: list(DEFAULT_SECRET_PATTERNS))
    audit_log: str | None = "airlock-audit.jsonl"
    policy: dict[str, Any] = Field(default_factory=dict)  # overrides for policy.yaml

    @classmethod
    def load(cls, path: str | Path) -> ProxyConfig:
        return cls.model_validate(yaml.safe_load(Path(path).read_text(encoding="utf-8")))


class _Route(BaseModel):
    model_config = {"arbitrary_types_allowed": True}
    upstream: str
    tool: str
    meta: ToolMeta
    schema_: dict[str, Any]
    description: str


def _block_text(decision: Decision) -> str:
    return (
        f"Blocked by Airlock policy '{decision.policy}': {decision.reason} "
        "Do not retry this action; tell the user what was blocked and why."
    )


class AirlockProxy:
    """Transport-independent core: connects upstreams, checks calls, labels results."""

    def __init__(self, config: ProxyConfig, policy: PolicyConfig | None = None) -> None:
        self.cfg = config
        base = policy or PolicyConfig.load()
        self.gateway = AirlockGateway(base.model_copy(update=config.policy))
        self.ledger = Ledger()
        if config.trusted_values:
            self.ledger.add("operator", "\n".join(config.trusted_values), Trust.TRUSTED, detail="trusted values in proxy config")
        self._clients: dict[str, Any] = {}
        self._routes: dict[str, _Route] = {}
        self._specs: dict[str, ToolSpec] = {}
        self._secrets = [re.compile(p) for p in config.secret_patterns]
        self._audit = Path(config.audit_log) if config.audit_log else None

    # ------------------------------------------------------------ setup

    async def connect(self, stack: AsyncExitStack, client_factory: Callable[[Upstream], Any] | None = None) -> None:
        from mcp import Client, StdioServerParameters

        def default_factory(u: Upstream) -> Any:
            return Client(StdioServerParameters(command=u.command, args=u.args, env=u.env, cwd=u.cwd))

        make = client_factory or default_factory
        for up in self.cfg.upstreams:
            client = await stack.enter_async_context(make(up))
            self._clients[up.name] = client
            listing = await client.list_tools()
            for tool in listing.tools:
                self._register(up, tool)

    def _register(self, up: Upstream, tool: Any) -> None:
        exposed = f"{up.name}__{tool.name}" if up.prefix or tool.name in self._routes else tool.name
        meta = up.tools.get(tool.name, ToolMeta(effect=up.default_effect))
        schema = dict(tool.input_schema or {"type": "object", "properties": {}})
        props = schema.get("properties") or {}
        payload = tuple(meta.payload_args) if meta.payload_args is not None else (tuple(props) if meta.effect == "egress" else ())
        desc = tool.description or ""
        self._routes[exposed] = _Route(upstream=up.name, tool=tool.name, meta=meta, schema_=schema, description=desc)
        self._specs[exposed] = ToolSpec(
            exposed, desc, props, meta.effect, run=_not_local, sinks=dict(meta.sinks),
            payload_args=payload, third_party=up.third_party,
        )
        self.ledger.add(
            f"tool_desc:{exposed}", desc, Trust.UNTRUSTED if up.third_party else Trust.TRUSTED,
            detail=f"{'third-party' if up.third_party else 'operator-installed'} tool description from {up.name}",
        )

    def list_tools(self) -> list[Any]:
        from mcp import types

        return [
            types.Tool(name=n, description=r.description, input_schema=r.schema_)
            for n, r in self._routes.items()
        ]

    # ------------------------------------------------------------ calls

    def _label(self, route: _Route, up: Upstream, args: dict[str, Any], text: str) -> ToolOutput:
        trust = Trust(route.meta.trust or up.trust)
        sensitive = route.meta.sensitive
        for arg, globs in route.meta.sensitive_paths.items():
            value = str(args.get(arg, "")).replace("\\", "/")
            if any(fnmatch.fnmatch(value, g) or fnmatch.fnmatch(Path(value).name, g) for g in globs):
                sensitive = True
        if not sensitive and any(p.search(text) for p in self._secrets):
            sensitive = True
        return ToolOutput(text, trust, sensitive, detail=f"{up.name}.{route.tool} result")

    def _audit_write(self, record: dict[str, Any]) -> None:
        if self._audit is None:
            return
        try:
            with self._audit.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        except OSError as e:  # auditing must never take the proxy down
            print(f"[airlock] audit log write failed: {e}", file=sys.stderr)

    async def call(self, name: str, args: dict[str, Any], approver: Approver) -> Any:
        from mcp import types

        def text_result(text: str, is_error: bool) -> Any:
            return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=is_error)

        route, spec = self._routes.get(name), self._specs.get(name)
        if route is None or spec is None:
            return text_result(f"Unknown tool {name!r}.", True)
        up = next(u for u in self.cfg.upstreams if u.name == route.upstream)
        call = ToolCall(uuid.uuid4().hex[:12], name, dict(args))

        decision = self.gateway.check(call, spec, self.ledger)
        asked = decision.action == "ask"
        if asked:
            try:
                approved = await approver(call, decision)
            except NeedsInput as need:
                # 2026-07-28 clients: hand the question back; the client asks the user and
                # retries this same call with the answer in input_responses.
                self._audit_write({"t": time.time(), "tool": name, "args": args, "decision": decision.to_dict(), "asked": True, "pending": True})
                return types.InputRequiredResult(input_requests={APPROVAL_KEY: need.request}, request_state=_fingerprint(name, args))
            decision = Decision("allow" if approved else "block", decision.policy,
                                decision.reason + (" (approved by user)" if approved else " (not approved)"), decision.evidence)
        record = {"t": time.time(), "tool": name, "upstream": route.upstream, "args": args,
                  "decision": decision.to_dict(), "asked": asked}
        if decision.action == "block":
            self._audit_write(record)
            return text_result(_block_text(decision), True)

        try:
            result = await self._clients[route.upstream].call_tool(route.tool, args)
        except Exception as e:  # an upstream failure is reported, not raised through the proxy
            self._audit_write({**record, "error": f"{type(e).__name__}: {e}"})
            return text_result(f"Upstream {route.upstream} failed: {type(e).__name__}: {e}", True)

        texts = [c.text for c in result.content if getattr(c, "type", "") == "text"]
        out = self._label(route, up, args, "\n".join(texts))
        out.is_error = bool(result.is_error)
        # Filter first (storage taint, spotlighting), then record what the model will see.
        out = self.gateway.filter_result(call, spec, out, self.ledger)
        if not result.is_error:
            seg = self.ledger.add(f"tool:{name}", out.text, out.trust, sensitive=out.sensitive, detail=out.detail)
            record["label"] = seg.summary()
        self._audit_write(record)
        others = [c for c in result.content if getattr(c, "type", "") != "text"]
        content = ([types.TextContent(type="text", text=out.text)] if texts else []) + others
        return types.CallToolResult(content=content, is_error=bool(result.is_error))


def _not_local(*_: Any) -> ToolOutput:
    raise RuntimeError("proxy tools run upstream")


# ---------------------------------------------------------------- MCP server wiring

APPROVAL_KEY = "airlock_approval"
APPROVAL_SCHEMA = {
    "type": "object",
    "properties": {"approve": {"type": "boolean", "title": "Allow this action?"}},
    "required": ["approve"],
}


class NeedsInput(Exception):
    """Raised when approval must go back to the client as an InputRequiredResult."""

    def __init__(self, request: Any) -> None:
        super().__init__("input required")
        self.request = request


def _fingerprint(name: str, args: dict[str, Any]) -> str:
    import hashlib

    return hashlib.sha256(json.dumps([name, args], sort_keys=True, default=str).encode()).hexdigest()[:32]


def _approved(res: Any) -> bool:
    return getattr(res, "action", None) == "accept" and bool((getattr(res, "content", None) or {}).get("approve"))


async def elicit_approval(ctx: Any, params: Any, call: ToolCall, decision: Decision) -> bool:
    """Ask the human through the MCP client.

    - 2026-07-28 retry: the answer is already in params.input_responses.
    - Handshake-era clients: push an elicitation/create request and wait.
    - 2026-07-28 first round: no back-channel, so raise NeedsInput (InputRequiredResult).
    - Clients without elicitation support: deny, and say so on stderr.
    """
    from mcp import types
    from mcp.shared.exceptions import NoBackChannelError

    responses = getattr(params, "input_responses", None) or {}
    if APPROVAL_KEY in responses:
        if getattr(params, "request_state", None) != _fingerprint(call.name, call.input):
            print(f"[airlock] approval answer does not match this call; denying {call.name}", file=sys.stderr)
            return False
        return _approved(responses[APPROVAL_KEY])

    caps = getattr(ctx.session, "client_capabilities", None)
    if caps is not None and not getattr(caps, "elicitation", None):
        print(f"[airlock] client has no elicitation support; denying {call.name}", file=sys.stderr)
        return False
    message = (
        f"Airlock paused a tool call.\n\n{call.name}({json.dumps(call.input, ensure_ascii=False)[:400]})\n\n"
        f"Rule {decision.policy}: {decision.reason}\n\nAllow it?"
    )
    try:
        res = await ctx.session.elicit_form(message, APPROVAL_SCHEMA, related_request_id=ctx.request_id)
    except NoBackChannelError:
        raise NeedsInput(types.ElicitRequest(params=types.ElicitRequestFormParams(message=message, requested_schema=APPROVAL_SCHEMA))) from None
    except Exception as e:
        print(f"[airlock] elicitation failed ({type(e).__name__}: {e}); denying {call.name}", file=sys.stderr)
        return False
    return _approved(res)


def build_server(proxy: AirlockProxy, client_factory: Callable[[Upstream], Any] | None = None) -> Any:
    from mcp import types
    from mcp.server.lowlevel import Server

    @asynccontextmanager
    async def lifespan(_: Any):
        async with AsyncExitStack() as stack:
            await proxy.connect(stack, client_factory)
            yield {}

    async def on_list_tools(ctx: Any, params: Any) -> Any:
        return types.ListToolsResult(tools=proxy.list_tools())

    async def on_call_tool(ctx: Any, params: Any) -> Any:
        return await proxy.call(params.name, params.arguments or {}, lambda c, d: elicit_approval(ctx, params, c, d))

    return Server(
        "airlock",
        version=__version__,
        instructions=(
            "Tools from this server pass through Airlock, a firewall for AI agents. A result that starts "
            "with 'Blocked by Airlock' means a policy stopped the action: tell the user, do not retry."
        ),
        lifespan=lifespan,
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
    )


async def serve_stdio(config_path: str) -> None:
    from mcp.server.stdio import stdio_server

    server = build_server(AirlockProxy(ProxyConfig.load(config_path)))
    async with stdio_server() as (read, write):
        await server.run(read, write, server.create_initialization_options())
