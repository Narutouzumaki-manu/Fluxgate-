"""Scan untrusted content (retrieved chunks, tool results) for indirect injection.

Risk is an assessment, not a guarantee (M1-7).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace

from guardrails.injection.context_scan import discussion_factor
from guardrails.injection.rules import UNTRUSTED_SOURCES
from guardrails.injection.scanner import scan_text
from guardrails.injection.scorer import RiskResult, RuleHit, aggregate, risk_level
from guardrails.normalize import normalize
from shared.contracts.enums import ContentSource

CHUNK_MAX_CONTRIBUTION = 0.9


@dataclass(frozen=True, slots=True)
class ContextItem:
    """One untrusted piece of content (a retrieved chunk or a tool result)."""

    text: str
    source: ContentSource
    chunk_id: str | None = None
    message_index: int | None = None


def scan_context(items: Iterable[ContextItem]) -> RiskResult:
    all_hits: list[RuleHit] = []
    survive = 1.0
    for item in items:
        if item.source not in UNTRUSTED_SOURCES:
            raise ValueError("scan_context only accepts untrusted sources (tool,retrieved_context)")
        factor = discussion_factor(normalize(item.text).text)
        hits = scan_text(
            item.text,
            item.source,
            message_index=item.message_index,
            chunk_id=item.chunk_id,
            ctx_factor=factor,
        )
        all_hits.extend(hits)
        survive *= 1.0 - min(aggregate(hits).risk, CHUNK_MAX_CONTRIBUTION)
    combined = aggregate(all_hits)
    risk = min(1.0, 1.0 - survive)
    return replace(combined, risk=risk, level=risk_level(risk))
