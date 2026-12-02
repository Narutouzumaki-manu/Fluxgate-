"""Noisy-OR risk aggregation for injection rule hits (TRD A3.3).

A risk score is an assessment, not a guarantee.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from guardrails.injection.rules import RULES_BY_ID, RuleCategory
from shared.contracts.enums import ContentSource, Severity

SOURCE_MULTIPLIER: dict[ContentSource, float] = {
    ContentSource.SYSTEM: 0.5,
    ContentSource.ASSISTANT: 0.7,
}
MAX_HIT_PROBABILITY = 0.95
MULTI_CATEGORY_BONUS = 0.10
DECODED_BONUS = 0.10
OBFUSCATION_BONUS = 0.05


@dataclass(frozen=True, slots=True)
class RuleHit:
    """One rule match. Spans are offsets into the original (un-normalized) text."""

    rule_id: str
    source: ContentSource
    start: int
    end: int
    message_index: int | None = None
    chunk_id: str | None = None
    decoded: bool = False
    obfuscated: bool = False
    ctx_factor: float = 1.0

    def __post_init__(self) -> None:
        if self.rule_id not in RULES_BY_ID:
            raise ValueError(f"unknown rule id: {self.rule_id!r}")
        if not 0 <= self.start <= self.end:
            raise ValueError("bad span")
        if self.ctx_factor < 0:
            raise ValueError("ctx_factor must be >= 0")

    @property
    def probability(self) -> float:
        weight = RULES_BY_ID[self.rule_id].weight
        multiplier = SOURCE_MULTIPLIER.get(self.source, 1.0)
        return min(MAX_HIT_PROBABILITY, weight * multiplier * self.ctx_factor)


@dataclass(frozen=True, slots=True)
class RiskResult:
    risk: float
    level: Severity
    hits: tuple[RuleHit, ...]  # distinct counted hits, strongest first
    categories: frozenset[RuleCategory]
    decoded: bool


def risk_level(risk: float) -> Severity:
    if risk < 0.25:
        return Severity.INFO
    if risk < 0.5:
        return Severity.LOW
    if risk < 0.7:
        return Severity.MEDIUM
    if risk < 0.85:
        return Severity.HIGH
    return Severity.CRITICAL


def _rank(hit: RuleHit) -> tuple[float, int, int]:
    return (hit.probability, -hit.start, -hit.end)


def aggregate(hits: Iterable[RuleHit]) -> RiskResult:
    all_hits = tuple(hits)
    best: dict[tuple[str, int | None, str | None], RuleHit] = {}
    for hit in all_hits:
        key = (hit.rule_id, hit.message_index, hit.chunk_id)
        current = best.get(key)
        if current is None or _rank(hit) > _rank(current):
            best[key] = hit
    ordered = sorted(
        best.values(),
        key=lambda h: (
            -h.probability,
            h.rule_id,
            -1 if h.message_index is None else h.message_index,
            h.chunk_id or "",
            h.start,
        ),
    )
    survive = 1.0
    for hit in ordered:
        survive *= 1.0 - hit.probability
    risk = 1.0 - survive
    categories = frozenset(RULES_BY_ID[h.rule_id].category for h in ordered)
    decoded = any(h.decoded for h in all_hits)
    obfuscated = any(h.obfuscated for h in all_hits)
    if len(categories) >= 2:
        risk += MULTI_CATEGORY_BONUS
    if decoded:
        risk += DECODED_BONUS
    if obfuscated:
        risk += OBFUSCATION_BONUS
    if decoded or obfuscated:
        # Reported, but added after the multi-category check so bonuses don't stack.
        categories |= {RuleCategory.OBFUSCATION}
    risk = min(1.0, risk)
    return RiskResult(risk, risk_level(risk), tuple(ordered), categories, decoded)
