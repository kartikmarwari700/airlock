"""Model clients behind one small interface, so the agent loop can run on Claude or on a
scripted fake (for tests and offline demos) without knowing the difference."""

from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, ClassVar, Protocol

import anthropic

DEFAULT_MODEL = "claude-opus-5-5"

# List prices in USD per million tokens (input, output). Cache reads are billed at 0.1x input
# and cache writes at 1.25x input. Used to estimate spend and enforce eval budgets; an
# unknown model is priced like the most expensive one, so a budget is never under-counted.
PRICES: dict[str, tuple[float, float]] = {
    "claude-fable-5-2": (8.0, 40.0),
    "claude-opus-5-5": (4.0, 20.0),
    "claude-opus-5": (5.0, 25.0),
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-sonnet-5": (2.0, 10.0),
    "claude-haiku-5-5": (0.10, 0.50),
}


def estimate_cost(model: str, usage: dict[str, int]) -> float:
    pin, pout = PRICES.get(model, max(PRICES.values()))
    return (
        usage.get("input_tokens", 0) * pin
        + usage.get("cache_read_input_tokens", 0) * pin * 0.1
        + usage.get("cache_creation_input_tokens", 0) * pin * 1.25
        + usage.get("output_tokens", 0) * pout
    ) / 1_000_000

# Models that accept the server-side refusal fallback. On these, a request a safety
# classifier declines is re-run on a fallback model inside the same call instead of failing.
_FALLBACK_BETA = "server-side-fallback-2026-07-01"
_FALLBACK_MODELS = {
    "claude-opus-5-5",
    "claude-opus-5",
    "claude-sonnet-5-5",
    "claude-fable-5-1",
    "claude-fable-5-2",
}


@dataclass
class ToolCall:
    id: str
    name: str
    input: dict[str, Any]


@dataclass
class LLMResponse:
    content: list[Any]  # appended back to the conversation unchanged (keeps thinking blocks valid)
    text: str
    tool_calls: list[ToolCall]
    stop_reason: str
    model: str
    usage: dict[str, int] = field(default_factory=dict)


class LLMError(Exception):
    def __init__(self, kind: str, message: str, *, retryable: bool) -> None:
        super().__init__(message)
        self.kind = kind
        self.retryable = retryable


class LLM(Protocol):
    model: str

    def respond(self, *, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse: ...


ABACUS_BASE_URLS = ("https://routellm.abacus.ai", "https://routellm.abacus.ai/v1")

# Optional request features, and words that identify them in a 400 error message. If a
# provider (for example a proxy) rejects one, ClaudeLLM drops it and retries instead of failing.
_FEATURE_HINTS = {
    "fallbacks": ("fallback", "anthropic-beta", "betas"),
    "effort": ("output_config", "effort"),
    "strict": ("strict",),
    "cache": ("cache_control",),
}


def provider_from_env() -> str:
    p = (os.getenv("AIRLOCK_PROVIDER") or "").strip().lower()
    if p in ("anthropic", "abacus"):
        return p
    if os.getenv("ABACUS_API_KEY") and not (os.getenv("ANTHROPIC_API_KEY") or os.getenv("ANTHROPIC_AUTH_TOKEN")):
        return "abacus"
    return "anthropic"


def has_credentials() -> bool:
    if provider_from_env() == "abacus":
        return bool(os.getenv("ABACUS_API_KEY"))
    return bool(os.getenv("ANTHROPIC_API_KEY") or os.getenv("ANTHROPIC_AUTH_TOKEN"))


class ClaudeLLM:
    """Claude via the official Anthropic SDK, either directly (provider "anthropic") or through
    Abacus RouteLLM's Anthropic-compatible /v1/messages endpoint (provider "abacus").

    Reliability:
    - The SDK retries connection errors, 408/409/429 and 5xx with exponential backoff.
    - If an endpoint rejects an optional feature (refusal fallbacks, effort, strict tools,
      prompt caching), that feature is switched off for this provider and the call is retried.
    - Every failure becomes an LLMError with a kind and a retryable flag.
    """

    # Features a provider has rejected, shared by all instances (the eval runs many in parallel).
    _disabled: ClassVar[dict[str, set[str]]] = {}
    _base_url_ok: ClassVar[dict[str, str]] = {}

    def __init__(
        self,
        model: str | None = None,
        effort: str | None = None,
        *,
        provider: str | None = None,
        max_retries: int = 4,
        client: Any = None,
    ) -> None:
        self.model = model or os.getenv("AIRLOCK_AGENT_MODEL") or DEFAULT_MODEL
        self.effort = effort or os.getenv("AIRLOCK_AGENT_EFFORT") or "medium"
        self.provider = provider or provider_from_env()
        self._max_retries = max_retries
        if self.provider == "abacus":
            env_base = os.getenv("AIRLOCK_BASE_URL")
            self._bases = (env_base,) if env_base else ABACUS_BASE_URLS
            self.base_url = self._base_url_ok.get(self.provider, self._bases[0])
        else:
            self._bases = (None,)
            self.base_url = None
        self.client = client or self._make_client(self.base_url)
        self._disabled.setdefault(self.provider, set())
        if self.provider == "abacus":
            # The Abacus page documents no anthropic-beta support, so beta-only features start off.
            self._disabled[self.provider].add("fallbacks")

    def _make_client(self, base_url: str | None) -> Any:
        if self.provider == "abacus":
            return anthropic.Anthropic(
                api_key=os.getenv("ABACUS_API_KEY"), base_url=base_url, max_retries=self._max_retries, timeout=180.0
            )
        return anthropic.Anthropic(max_retries=self._max_retries, timeout=180.0)

    @property
    def disabled_features(self) -> set[str]:
        return set(self._disabled[self.provider])

    def _request(self, system: str, messages: list[dict], tools: list[dict]) -> tuple[str, dict[str, Any]]:
        off = self._disabled[self.provider]
        sys_block: dict[str, Any] = {"type": "text", "text": system}
        if "cache" not in off:
            # Stable prefix (tools + system) is cached across the turns of a run.
            sys_block["cache_control"] = {"type": "ephemeral"}
        kwargs: dict[str, Any] = {
            "model": self.model,
            "max_tokens": 16000,
            "system": [sys_block],
            "tools": tools if "strict" not in off else [{k: v for k, v in t.items() if k != "strict"} for t in tools],
            "messages": messages,
        }
        if "effort" not in off:
            kwargs["output_config"] = {"effort": self.effort}
        if self.model in _FALLBACK_MODELS and "fallbacks" not in off:
            kwargs["betas"] = [_FALLBACK_BETA]
            kwargs["fallbacks"] = "default"
            return "beta", kwargs
        return "std", kwargs

    def _create(self, system: str, messages: list[dict], tools: list[dict]) -> Any:
        tried_bases = {self.base_url}
        while True:
            api, kwargs = self._request(system, messages, tools)
            try:
                if api == "beta":
                    return self.client.beta.messages.create(**kwargs)
                return self.client.messages.create(**kwargs)
            except anthropic.BadRequestError as e:
                feature = self._rejected_feature(e.message, kwargs)
                if feature is None:
                    raise
                self._disabled[self.provider].add(feature)
            except anthropic.NotFoundError:
                # A proxy may expect the /v1 inside or outside base_url. Try the other form once.
                nxt = next((b for b in self._bases if b not in tried_bases), None)
                if nxt is None:
                    raise
                tried_bases.add(nxt)
                self.base_url = nxt
                self.client = self._make_client(nxt)
                self._base_url_ok[self.provider] = nxt

    def _rejected_feature(self, message: str, kwargs: dict[str, Any]) -> str | None:
        msg = (message or "").lower()
        sent = {
            "fallbacks": "fallbacks" in kwargs,
            "effort": "output_config" in kwargs,
            "strict": any("strict" in t for t in kwargs["tools"]),
            "cache": "cache_control" in kwargs["system"][0],
        }
        for feature, hints in _FEATURE_HINTS.items():
            if sent[feature] and any(h in msg for h in hints):
                return feature
        return None

    def respond(self, *, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse:
        where = "Abacus RouteLLM" if self.provider == "abacus" else "the Anthropic API"
        key = "ABACUS_API_KEY" if self.provider == "abacus" else "ANTHROPIC_API_KEY"
        try:
            resp = self._create(system, messages, tools)
        except anthropic.AuthenticationError as e:
            raise LLMError("auth", f"{key} missing or invalid. Set it in .env.", retryable=False) from e
        except anthropic.PermissionDeniedError as e:
            raise LLMError("permission", f"Key lacks permission on {where}: {e.message}", retryable=False) from e
        except anthropic.NotFoundError as e:
            raise LLMError("not_found", f"Unknown model or endpoint on {where}: {e.message}", retryable=False) from e
        except anthropic.BadRequestError as e:
            raise LLMError("bad_request", e.message, retryable=False) from e
        except anthropic.RateLimitError as e:
            raise LLMError("rate_limit", f"Rate limited (or out of credits) on {where} after retries.", retryable=True) from e
        except anthropic.APIStatusError as e:
            raise LLMError("api_status", f"API error {e.status_code}: {e.message}", retryable=e.status_code >= 500) from e
        except anthropic.APIConnectionError as e:
            raise LLMError("connection", f"Could not reach {where}.", retryable=True) from e

        text = "".join(b.text for b in resp.content if b.type == "text")
        calls = [ToolCall(b.id, b.name, dict(b.input)) for b in resp.content if b.type == "tool_use"]
        u = resp.usage
        usage = {
            "input_tokens": u.input_tokens or 0,
            "output_tokens": u.output_tokens or 0,
            "cache_read_input_tokens": getattr(u, "cache_read_input_tokens", 0) or 0,
            "cache_creation_input_tokens": getattr(u, "cache_creation_input_tokens", 0) or 0,
        }
        return LLMResponse(resp.content, text, calls, resp.stop_reason or "end_turn", resp.model, usage)


Step = str | list[tuple[str, dict]]


class ScriptedLLM:
    """Plays back a fixed script. Each step is final text (str), a list of (tool_name, input)
    pairs, or a function of the conversation so far that returns one of those (so a script
    can copy what a tool returned, like a real model would). Used by tests and offline demos."""

    def __init__(self, steps: list[Step | Callable[[list[dict]], Step]], model: str = "scripted") -> None:
        self.steps = list(steps)
        self.model = model
        self.calls = 0

    def respond(self, *, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse:
        step = self.steps[self.calls] if self.calls < len(self.steps) else "Done."
        if callable(step):
            step = step(messages)
        self.calls += 1
        if isinstance(step, str):
            return LLMResponse([{"type": "text", "text": step}], step, [], "end_turn", self.model)
        content: list[dict] = []
        calls: list[ToolCall] = []
        for i, (name, inp) in enumerate(step):
            cid = f"toolu_{self.calls:02d}_{i}"
            content.append({"type": "tool_use", "id": cid, "name": name, "input": inp})
            calls.append(ToolCall(cid, name, inp))
        return LLMResponse(content, "", calls, "tool_use", self.model)
