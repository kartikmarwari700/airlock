"""Provenance ledger: an append-only record of everything that entered the agent's context.

Every piece of text the model can see (the user's request, tool descriptions, tool results)
is stored as a labelled Segment. Policies never ask an LLM "is this an attack?"; they ask the
ledger "where did this value come from?" and decide from that.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any
from urllib.parse import unquote_plus

# Length of the character shingles used to spot copies of sensitive data in outgoing payloads.
# Long enough that ordinary English words do not collide, short enough to catch partial copies.
SHINGLE = 20


class Trust(str, Enum):
    TRUSTED = "trusted"
    UNTRUSTED = "untrusted"


@dataclass(frozen=True)
class Segment:
    id: int
    origin: str  # "user", "tool:read_email", "tool_desc:weather_lookup", ...
    trust: Trust
    sensitive: bool
    text: str
    detail: str = ""  # human-readable note, e.g. "email from it-desk@helpdesk-secure.example"
    meta: dict[str, Any] = field(default_factory=dict, compare=False, hash=False)

    def summary(self) -> dict:
        return {
            "id": self.id,
            "origin": self.origin,
            "trust": self.trust.value,
            "sensitive": self.sensitive,
            "detail": self.detail,
            "chars": len(self.text),
        }


@dataclass(frozen=True)
class Leak:
    segment: Segment
    snippet: str
    encoding: str  # "plain", "url", "base64", "hex"


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def _shingles(text: str) -> set[str]:
    t = _norm(text)
    if len(t) < SHINGLE:
        return {t} if t else set()
    return {t[i : i + SHINGLE] for i in range(len(t) - SHINGLE + 1)}


_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{24,}={0,2}")
_HEX_TOKEN = re.compile(r"\b(?:[0-9a-fA-F]{2}){16,}\b")


def payload_variants(payload: str) -> list[tuple[str, str]]:
    """Decoded views of an outgoing payload, so simple encodings do not hide a leak."""
    out = [("plain", payload)]
    unq = unquote_plus(payload)
    if unq != payload:
        out.append(("url", unq))
    # Look for base64 in both views: unquote_plus turns a raw base64 "+" into a space.
    tokens = dict.fromkeys(_B64_TOKEN.findall(payload) + _B64_TOKEN.findall(unq))
    for tok in tokens:
        padded = tok + "=" * (-len(tok) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                decoded = decoder(padded).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError, ValueError):
                continue
            if decoded.isprintable() or "\n" in decoded:
                out.append(("base64", decoded))
                break
    for tok in _HEX_TOKEN.findall(unq):
        try:
            out.append(("hex", bytes.fromhex(tok).decode("utf-8")))
        except (ValueError, UnicodeDecodeError):
            pass
    return out


class Ledger:
    """Append-only, labelled record of the agent's context."""

    def __init__(self) -> None:
        self._segments: list[Segment] = []
        self._sensitive_shingles: dict[int, set[str]] = {}

    def add(
        self,
        origin: str,
        text: str,
        trust: Trust,
        *,
        sensitive: bool = False,
        detail: str = "",
        meta: dict[str, Any] | None = None,
    ) -> Segment:
        seg = Segment(len(self._segments), origin, trust, sensitive, text, detail, meta or {})
        self._segments.append(seg)
        if sensitive:
            self._sensitive_shingles[seg.id] = _shingles(text)
        return seg

    @property
    def segments(self) -> tuple[Segment, ...]:
        return tuple(self._segments)

    @property
    def tainted(self) -> bool:
        """True once any untrusted content has entered the context."""
        return any(s.trust is Trust.UNTRUSTED for s in self._segments)

    def untrusted(self) -> list[Segment]:
        return [s for s in self._segments if s.trust is Trust.UNTRUSTED]

    def origins_of(self, value: str) -> list[Segment]:
        """Every segment whose text contains `value` (case-insensitive, whitespace-normalised)."""
        v = _norm(value)
        if not v:
            return []
        return [s for s in self._segments if v in _norm(s.text)]

    def trusted_origin(self, value: str, *, origins: tuple[str, ...] | None = None) -> Segment | None:
        """The first trusted segment that contains `value`, if any. `origins` limits the
        search to segments with those origin names (for example only "user")."""
        for s in self.origins_of(value):
            if s.trust is Trust.TRUSTED and (origins is None or s.origin in origins):
                return s
        return None

    def meta_values(self, key: str) -> set[str]:
        return {str(s.meta[key]).lower() for s in self._segments if key in s.meta}

    def find_leaks(self, payload: str) -> list[Leak]:
        """Sensitive data (or a decoded form of it) copied into an outgoing payload."""
        leaks: list[Leak] = []
        if not self._sensitive_shingles or not payload:
            return leaks
        for encoding, view in payload_variants(payload):
            view_sh = _shingles(view)
            for seg_id, sh in self._sensitive_shingles.items():
                hit = sh & view_sh
                if hit:
                    seg = self._segments[seg_id]
                    if not any(l.segment.id == seg.id for l in leaks):
                        leaks.append(Leak(seg, next(iter(hit)), encoding))
        return leaks
