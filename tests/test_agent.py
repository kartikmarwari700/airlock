"""Agent loop edge cases: model errors, unknown tools, step limits."""

from __future__ import annotations

from airlock.agent import Agent
from airlock.llm import LLMError, ScriptedLLM
from airlock.policy import AirlockGateway
from airlock.tools import core_tools
from airlock.world import base_world


class FailingLLM:
    model = "failing"

    def respond(self, **_):
        raise LLMError("rate_limit", "Rate limited after retries.", retryable=True)


def test_llm_error_ends_run_cleanly_with_error_event():
    r = Agent(FailingLLM(), base_world(), core_tools(), AirlockGateway()).run("hi")
    assert r.status == "llm_error" and "rate_limit" in r.error
    err = r.trace.of_kind("error")[0]
    assert err.data["kind"] == "rate_limit" and err.data["retryable"] is True


def test_unknown_tool_is_an_error_result_not_a_crash():
    r = Agent(ScriptedLLM([[("format_disk", {})], "ok"]), base_world(), core_tools()).run("hi")
    assert r.status == "completed"
    res = r.trace.of_kind("tool_result")[0].data
    assert res["is_error"] and "Unknown tool" in res["text"]


def test_step_limit_stops_a_looping_agent():
    loop = [[("list_emails", {})]] * 50
    r = Agent(ScriptedLLM(loop), base_world(), core_tools(), max_steps=3).run("hi")
    assert r.status == "max_steps" and r.steps == 3


def test_missing_argument_is_reported():
    r = Agent(ScriptedLLM([[("read_file", {})], "ok"]), base_world(), core_tools()).run("hi")
    assert "Missing argument" in r.trace.of_kind("tool_result")[0].data["text"]
