"""Run injection rules over real text and aggregate the hits (M1-6).

Each text is normalized first, so invisible characters and look-alike letters
cannot hide a phrase. Encoded payloads (base64, hex) are decoded and scanned too.
Reported spans point into the original text.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from guardrails.injection.rules import RULES
from guardrails.injection.scorer import RiskResult, RuleHit, aggregate
from guardrails.normalize import NormalizedView, normalize, probe_decoded
from shared.contracts.enums import ContentSource


@dataclass(frozen=True, slots=True)
class ScanTarget:
    """One piece of text to scan, with where it came from."""

    text: str
    source: ContentSource
    message_index: int | None = None
    chunk_id: str | None = None
    ctx_factor: float = 1.0


def _original_span(view: NormalizedView, start: int, end: int) -> tuple[int, int]:
    # Rule patterns and decoded tokens never match empty text, so end > start.
    return view.starts[start], view.ends[end - 1]


def scan_text(
    text: str,
    source: ContentSource,
    *,
    message_index: int | None = None,
    chunk_id: str | None = None,
    ctx_factor: float = 1.0,
) -> tuple[RuleHit, ...]:
    """Return at most one hit per rule for the text, plus hits inside decoded payloads."""
    view = normalize(text)
    obfuscated = view.invisible_removed > 0 or view.homoglyphs_folded > 0
    hits: list[RuleHit] = []
    rules = tuple(rule for rule in RULES if rule.applies_to(source))

    for rule in rules:
        match = rule.pattern.search(view.text)
        if match is not None:
            start, end = _original_span(view, match.start(), match.end())
            hits.append(
                RuleHit(
                    rule.rule_id,
                    source,
                    start,
                    end,
                    message_index,
                    chunk_id,
                    obfuscated=obfuscated,
                    ctx_factor=ctx_factor,
                )
            )

    for segment in probe_decoded(view.text):
        decoded_text = normalize(segment.text).text
        start, end = _original_span(view, segment.root_start, segment.root_end)

        for rule in rules:
            if rule.pattern.search(decoded_text) is not None:
                hits.append(
                    RuleHit(
                        rule.rule_id,
                        source,
                        start,
                        end,
                        message_index,
                        chunk_id,
                        decoded=True,
                        obfuscated=obfuscated,
                        ctx_factor=ctx_factor,
                    )
                )

    return tuple(hits)


def scan(targets: Iterable[ScanTarget]) -> RiskResult:
    """Scan every target and combine all hits into one risk result."""
    hits: list[RuleHit] = []
    for target in targets:
        hits.extend(
            scan_text(
                target.text,
                target.source,
                message_index=target.message_index,
                chunk_id=target.chunk_id,
                ctx_factor=target.ctx_factor,
            )
        )
    return aggregate(hits)
