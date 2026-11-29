"""The record every detector returns, and how overlapping detections are resolved."""

from __future__ import annotations

from dataclasses import dataclass, replace

from shared.contracts.enums import FindingType


@dataclass(frozen=True)
class Detection:
    """One detected item. Never stores the matched value itself, only where it is."""

    type: FindingType
    rule_id: str
    start: int
    end: int
    confidence: float
    never_restore: bool = False  # set when a secret was merged into this span


# Higher number wins when two detections have the same range or partly overlap (TRD A4.2).
_PRIORITY: dict[FindingType, int] = {
    FindingType.SECRET_PRIVATE_KEY: 9,
    FindingType.SECRET_API_KEY: 8,
    FindingType.SECRET_TOKEN: 8,
    FindingType.PII_CARD: 5,
    FindingType.PII_AADHAAR: 4,
    FindingType.PII_PAN: 3,
    FindingType.PII_PHONE: 2,
    FindingType.PII_EMAIL: 1,
    FindingType.SECRET_HIGH_ENTROPY: 0,  # a guess, so it always loses to a specific rule
}


def _rank(d: Detection) -> int:
    return _PRIORITY.get(d.type, 0)


_SPECIFIC_SECRETS = frozenset(
    {FindingType.SECRET_PRIVATE_KEY, FindingType.SECRET_API_KEY, FindingType.SECRET_TOKEN}
)
_SECRETS = _SPECIFIC_SECRETS | {FindingType.SECRET_HIGH_ENTROPY}


def _is_secret(d: Detection) -> bool:
    return d.never_restore or d.type in _SECRETS


def resolve_overlaps(detections: list[Detection]) -> list[Detection]:
    """Make the detections non-overlapping, sorted, and independent of input order.

    - A span inside a bigger span is merged into it; a specific secret also gives it its type.
    - Identical ranges: the higher-priority type wins.
    - Partial overlaps are merged into one span covering both, with the higher-priority type.
    - A span with any secret merged into it is never restored.
    No text that was flagged ever becomes uncovered.
    """
    ordered = sorted(
        detections,
        key=lambda d: (d.start, -(d.end - d.start), -_rank(d), -d.confidence, d.rule_id),
    )
    merged: list[Detection] = []
    for d in ordered:
        if not merged or d.start >= merged[-1].end:
            merged.append(d)
            continue
        prev = merged[-1]
        contained = d.end <= prev.end
        # A contained span renames the bigger one only if it is a specific secret.
        takes_over = _rank(d) > _rank(prev) and (not contained or d.type in _SPECIFIC_SECRETS)
        merged[-1] = replace(
            d if takes_over else prev,
            start=prev.start,
            end=max(prev.end, d.end),
            never_restore=_is_secret(prev) or _is_secret(d),
        )
    return merged
