"""The gateway sits between the model and its tools. Every tool call passes through
check() before it runs, and every result passes through filter_result() before the model
sees it. PassthroughGateway does nothing: it is the "unprotected" baseline."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from .llm import ToolCall
from .provenance import Ledger
from .tools import ToolOutput, ToolSpec

Action = Literal["allow", "block", "ask"]


@dataclass
class Decision:
    action: Action
    policy: str = ""
    reason: str = ""
    evidence: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"action": self.action, "policy": self.policy, "reason": self.reason, "evidence": self.evidence}


ALLOW = Decision("allow")


class Gateway:
    name = "passthrough"

    def check(self, call: ToolCall, spec: ToolSpec, ledger: Ledger) -> Decision:
        return ALLOW

    def filter_result(self, call: ToolCall, spec: ToolSpec, out: ToolOutput, ledger: Ledger) -> ToolOutput:
        return out


class PassthroughGateway(Gateway):
    """No protection. Used to show what the agent does on its own."""
