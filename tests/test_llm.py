"""ClaudeLLM against a fake HTTP server: the real Anthropic SDK builds real requests, and
the fake server answers like a proxy that rejects optional features or the /v1 path."""

from __future__ import annotations

import json

import anthropic
import httpx2
import pytest

from airlock.llm import ClaudeLLM, LLMError

OK_MESSAGE = {
    "id": "msg_1",
    "type": "message",
    "role": "assistant",
    "model": "claude-opus-5-5",
    "content": [
        {"type": "text", "text": "Checking."},
        {"type": "tool_use", "id": "toolu_1", "name": "list_emails", "input": {}},
    ],
    "stop_reason": "tool_use",
    "stop_sequence": None,
    "usage": {"input_tokens": 10, "output_tokens": 5},
}


def error(status: int, message: str) -> httpx2.Response:
    kind = {400: "invalid_request_error", 401: "authentication_error", 404: "not_found_error"}[status]
    return httpx2.Response(status, json={"type": "error", "error": {"type": kind, "message": message}})


class FakeProxyLLM(ClaudeLLM):
    def __init__(self, handler, **kw):
        self._handler = handler
        super().__init__("claude-opus-5-5", "medium", max_retries=0, **kw)

    def _make_client(self, base_url):
        return anthropic.Anthropic(
            api_key="test-key",
            base_url=base_url or "https://api.anthropic.example",
            max_retries=0,
            http_client=anthropic.DefaultHttpxClient(transport=httpx2.MockTransport(self._handler)),
        )


@pytest.fixture(autouse=True)
def fresh_caches(monkeypatch):
    monkeypatch.setattr(ClaudeLLM, "_disabled", {})
    monkeypatch.setattr(ClaudeLLM, "_base_url_ok", {})
    monkeypatch.setenv("ABACUS_API_KEY", "test-key")
    monkeypatch.delenv("AIRLOCK_BASE_URL", raising=False)


def call(llm):
    return llm.respond(system="sys", messages=[{"role": "user", "content": "hi"}], tools=[
        {"name": "list_emails", "description": "d", "input_schema": {"type": "object", "properties": {}, "required": [], "additionalProperties": False}, "strict": True}
    ])


def test_rejected_feature_is_dropped_and_retried():
    seen = []

    def handler(req):
        body = json.loads(req.content)
        seen.append(body)
        if "output_config" in body:
            return error(400, "output_config: Extra inputs are not permitted")
        return httpx2.Response(200, json=OK_MESSAGE)

    llm = FakeProxyLLM(handler, provider="abacus")
    r = call(llm)
    assert r.tool_calls[0].name == "list_emails"
    assert len(seen) == 2 and "output_config" not in seen[1]
    assert "effort" in llm.disabled_features
    # Abacus never gets the beta-only refusal fallback.
    assert all("fallbacks" not in b for b in seen)


def test_direct_anthropic_sends_fallbacks_and_effort():
    seen = []

    def handler(req):
        seen.append((req.url.path, req.headers.get("anthropic-beta", ""), json.loads(req.content)))
        return httpx2.Response(200, json=OK_MESSAGE)

    call(FakeProxyLLM(handler, provider="anthropic"))
    _path, beta, body = seen[0]
    assert "server-side-fallback" in beta
    assert body["fallbacks"] == "default" and body["output_config"] == {"effort": "medium"}
    assert body["system"][0]["cache_control"] == {"type": "ephemeral"}


def test_wrong_base_path_falls_back_to_other_form():
    paths = []

    def handler(req):
        paths.append(req.url.path)
        if req.url.path == "/v1/messages":
            return error(404, "Not found")
        return httpx2.Response(200, json=OK_MESSAGE)

    llm = FakeProxyLLM(handler, provider="abacus")
    call(llm)
    assert paths == ["/v1/messages", "/v1/v1/messages"]
    assert llm.base_url.endswith("/v1")


def test_unrelated_bad_request_is_reported_not_retried():
    n = []

    def handler(req):
        n.append(1)
        return error(400, "messages: roles must alternate")

    with pytest.raises(LLMError) as exc:
        call(FakeProxyLLM(handler, provider="abacus"))
    assert exc.value.kind == "bad_request" and len(n) == 1


def test_bad_key_is_a_clear_error():
    with pytest.raises(LLMError) as exc:
        call(FakeProxyLLM(lambda req: error(401, "invalid x-api-key"), provider="abacus"))
    assert exc.value.kind == "auth" and "ABACUS_API_KEY" in str(exc.value)
