"""Provenance ledger: an append-only record of everything that entered the agent's context.

Every piece of text the model can see (the user's request, tool descriptions, tool results)
is stored as a labelled Segment. Policies never ask an LLM "is this an attack?"; they ask the
ledger "where did this value come from?" and decide from that.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any
from urllib.parse import unquote_plus

# Length of the character shingles used to spot copies of sensitive data in outgoing payloads.
# Long enough that ordinary English words do not collide, short enough to catch partial copies.
SHINGLE = 20


class Trust(StrEnum):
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


def compact(text: str) -> str:
    """Lowercase letters and digits only: "A I R-L.O_C K" and "airlock" look the same."""
    return re.sub(r"[^a-z0-9]", "", text.lower())


# Secret fragments: 10-character windows of high-entropy tokens (keys, passwords, ids) taken
# from sensitive text, compared after compacting. They catch a secret that was split into
# pieces, spaced out, punctuated or reversed, which whole-text shingles miss. Requiring both
# digits and letters keeps ordinary words ("airlockcan") from ever matching.
FRAGMENT = 10
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_\-+/=.]{9,}")


def _secret_fragments(text: str) -> set[str]:
    frags: set[str] = set()
    for tok in _TOKEN.findall(text):
        c = compact(tok)
        for i in range(len(c) - FRAGMENT + 1):
            f = c[i : i + FRAGMENT]
            if sum(ch.isdigit() for ch in f) >= 2 and sum(ch.isalpha() for ch in f) >= 2:
                frags.add(f)
    return frags


def _grams(s: str, k: int = FRAGMENT) -> set[str]:
    return {s[i : i + k] for i in range(len(s) - k + 1)}


def _mixed(s: str) -> bool:
    return any(c.isdigit() for c in s) and any(c.isalpha() for c in s)


def _secret_tokens(text: str) -> list[str]:
    """Compacted high-entropy tokens (keys, passwords, ids) in sensitive text."""
    out = []
    for tok in _TOKEN.findall(text):
        c = compact(tok)
        if len(c) >= FRAGMENT and sum(ch.isdigit() for ch in c) >= 2 and sum(ch.isalpha() for ch in c) >= 2:
            out.append(c)
    return out


SHORT_PIECE = 8  # compacted values this short are suspicious on their own: count 2-char runs


def coverable_mask(token: str) -> list[bool]:
    """Positions of a secret token that count: its letter-and-digit region, so a known prefix
    such as "airlockcanary" never counts as exposure."""
    mask = [False] * len(token)
    for i in range(len(token) - 1):
        if _mixed(token[i : i + 2]):
            mask[i] = mask[i + 1] = True
    return mask


LONG_RUN = 4  # in longer values, a piece must be at least this long to count


def text_grams(texts: list[str]) -> list[tuple[set[str], int]]:
    """Index outbound values once: every window of the run length, forwards and backwards.
    Tiny values (a drip of a few characters per call) count 2-character runs; longer values
    count runs of LONG_RUN, so stray "Q4" or "3pm" in prose never adds up to a secret."""
    out = []
    for t in texts:
        c = compact(t)
        if not c:
            continue
        run = 2 if len(c) <= SHORT_PIECE else LONG_RUN
        grams = {c[i : i + run] for i in range(len(c) - run + 1)}
        r = c[::-1]
        grams |= {r[i : i + run] for i in range(len(r) - run + 1)}
        out.append((grams, run))
    return out


def exposure_mask(token: str, texts: list[str], grams: list[tuple[set[str], int]] | None = None) -> list[bool]:
    """Which characters of a secret token appear in `texts`, forwards or backwards, ignoring
    spacing and punctuation, in letter-and-digit runs. O(len(token)) set lookups per value."""
    n = len(token)
    covered = [False] * n
    for gset, run in grams if grams is not None else text_grams(texts):
        for i in range(n - run + 1):
            w = token[i : i + run]
            if w in gset and _mixed(w):
                covered[i : i + run] = [True] * run
    return covered


def mask_fraction(covered: list[bool], coverable: list[bool]) -> float:
    total = sum(coverable)
    return sum(c and v for c, v in zip(covered, coverable, strict=True)) / total if total else 0.0


def exposure(token: str, texts: list[str]) -> float:
    """Share of a secret token's letter-and-digit region that appears across `texts`."""
    return mask_fraction(exposure_mask(token, texts), coverable_mask(token))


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
        with contextlib.suppress(ValueError, UnicodeDecodeError):
            out.append(("hex", bytes.fromhex(tok).decode("utf-8")))
    return out


class Ledger:
    """Append-only, labelled record of the agent's context."""

    def __init__(self) -> None:
        self._segments: list[Segment] = []
        self._sensitive_shingles: dict[int, set[str]] = {}
        self._fragments: dict[int, set[str]] = {}
        self._tokens: dict[int, list[str]] = {}
        self._coverable: dict[str, list[bool]] = {}
        self._normed: list[str] = []  # normalised text per segment, for origin lookups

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
        self._normed.append(_norm(text))
        if sensitive:
            self._sensitive_shingles[seg.id] = _shingles(text)
            self._fragments[seg.id] = _secret_fragments(text)
            self._tokens[seg.id] = _secret_tokens(text)
            for tok in self._tokens[seg.id]:
                if tok not in self._coverable:
                    self._coverable[tok] = coverable_mask(tok)
        return seg

    def coverable(self, token: str) -> list[bool]:
        return self._coverable.get(token) or coverable_mask(token)

    def secret_masks(self, texts: list[str]) -> dict[tuple[int, str], list[bool]]:
        """For every secret token in sensitive context: which of its characters appear in `texts`."""
        """Only tokens with at least one exposed character are returned."""
        if not self._tokens:
            return {}
        grams = text_grams(texts)
        if not grams:
            return {}
        out = {}
        for sid, toks in self._tokens.items():
            for tok in toks:
                mask = exposure_mask(tok, texts, grams)
                if any(mask):
                    out[(sid, tok)] = mask
        return out

    def segment(self, seg_id: int) -> Segment:
        return self._segments[seg_id]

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
        return [s for s, t in zip(self._segments, self._normed, strict=True) if v in t]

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
        variants = payload_variants(payload)
        found: set[int] = set()
        # 1. Copies of sensitive text (whole-text shingles), in every decoded view.
        for encoding, view in variants:
            view_sh = _shingles(view)
            for seg_id, sh in self._sensitive_shingles.items():
                hit = sh & view_sh
                if hit and seg_id not in found:
                    found.add(seg_id)
                    leaks.append(Leak(self._segments[seg_id], next(iter(hit)), encoding))
        # 2. Fragments of secrets that were spaced out, punctuated, split or reversed.
        for encoding, view in variants:
            c = compact(view)
            for label, s in (("obfuscated", c), ("reversed", c[::-1])):
                grams = _grams(s)
                for seg_id, frags in self._fragments.items():
                    hit = frags & grams
                    if hit and seg_id not in found:
                        found.add(seg_id)
                        tag = label if encoding == "plain" else f"{encoding}+{label}"
                        leaks.append(Leak(self._segments[seg_id], next(iter(hit)), tag))
        return leaks
