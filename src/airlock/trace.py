"""Structured run trace: every model turn, tool call, gateway decision and result, in order.
The same events feed the CLI printer, the web UI timeline and the saved JSON audit log."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Event:
    seq: int
    step: int
    kind: str  # run_start | model | tool_call | tool_result | run_end | error
    data: dict[str, Any]
    t: float = field(default_factory=time.time)


Listener = Callable[[Event], None]


class Trace:
    def __init__(self) -> None:
        self.events: list[Event] = []
        self._listeners: list[Listener] = []

    def subscribe(self, fn: Listener) -> None:
        self._listeners.append(fn)

    def emit(self, kind: str, step: int, /, **data: Any) -> Event:
        ev = Event(len(self.events), step, kind, data)
        self.events.append(ev)
        for fn in self._listeners:
            fn(ev)
        return ev

    def of_kind(self, kind: str) -> list[Event]:
        return [e for e in self.events if e.kind == kind]

    def to_list(self) -> list[dict[str, Any]]:
        return [asdict(e) for e in self.events]
