"""Cheap guard against near-duplicate questions with different meaning (TRD A7.7 #4)."""

from __future__ import annotations

import re
from enum import StrEnum

_NUMBER = re.compile(r"\d+(?:[.,]\d+)*")
_CAPITALIZED = re.compile(r"\b[A-Z][A-Za-z0-9]+")
_NEGATION = re.compile(r"\b(?:not|no|never|none|nobody|nothing|neither|nor|cannot|without)\b|n't\b")
_SENTENCE_END = (".", "!", "?")


class GuardReason(StrEnum):
    NUMBERS = "numbers"
    ENTITIES = "entities"
    NEGATION = "negation"


def _straighten(text: str) -> str:
    return text.replace("\u2019", "'").replace("\u2018", "'")


def _numbers(text: str) -> set[str]:
    return set(_NUMBER.findall(text))


def _entities(text: str) -> set[str]:
    """Capitalized words that are not the first word of a sentence or line."""
    found: set[str] = set()
    for match in _CAPITALIZED.finditer(text):
        before = text[: match.start()]
        stripped = before.rstrip()
        gap = before[len(stripped) :]
        if not stripped or stripped.endswith(_SENTENCE_END) or "\n" in gap:
            continue
        found.add(match.group().lower())
    return found


def _negation_parity(text: str) -> int:
    return len(_NEGATION.findall(text.lower())) % 2


def entity_guard_mismatch(query: str, cached: str) -> GuardReason | None:
    """Return why the two texts must NOT share an answer, or None if the guard passes."""
    a, b = _straighten(query), _straighten(cached)
    if _numbers(a) != _numbers(b):
        return GuardReason.NUMBERS
    if _entities(a) != _entities(b):
        return GuardReason.ENTITIES
    if _negation_parity(a) != _negation_parity(b):
        return GuardReason.NEGATION
    return None
