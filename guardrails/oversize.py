"""Oversize request helpers (M1-8 step 5a).

An oversize request gets a truncated injection scan (head and tail of each long text) but
is still redacted in full. LIMIT: the middle of a cut text is not scanned for injection.
"""

from __future__ import annotations

from collections.abc import Sequence

from shared.contracts.enums import (
    ContentSource,
    Decision,
    FindingType,
    RedactionAction,
    Severity,
)
from shared.contracts.guardrails import Finding, GuardrailPolicy

OVERSIZE_RULE_ID = "FG-OVERSIZE-001"

_ACTION_FOR_DECISION: dict[Decision, RedactionAction] = {
    Decision.ALLOW: RedactionAction.ALLOW,
    Decision.WARN: RedactionAction.WARN,
    Decision.BLOCK: RedactionAction.BLOCK,
}


def is_oversize(total_chars: int, policy: GuardrailPolicy) -> bool:
    return total_chars > policy.max_inspect_chars


def scan_budget(policy: GuardrailPolicy) -> int:
    """Characters the injection scan may read on an oversize request (default 100k + 50k)."""
    return policy.max_inspect_chars * 3 // 4


def _cut(text: str, keep: int) -> str:
    if keep >= len(text):
        return text
    if keep <= 0:
        return ""
    head = keep * 2 // 3
    tail = keep - head
    return text[:head] + " " + text[len(text) - tail :]


def shrink_to_budget(texts: Sequence[str], budget: int) -> list[str]:
    """Cut long texts so the total is about `budget`; short texts are kept whole.

    Each cut text keeps its head (2/3 of its share) and tail (1/3), joined by one space,
    so the result can be one character longer than its share.
    """
    if budget < 0:
        raise ValueError("budget must not be negative")
    if sum(len(t) for t in texts) <= budget:
        return list(texts)
    keep = [0] * len(texts)
    remaining = budget
    for rank, i in enumerate(sorted(range(len(texts)), key=lambda j: len(texts[j]))):
        share = remaining // (len(texts) - rank)
        keep[i] = min(len(texts[i]), share)
        remaining -= keep[i]
    return [_cut(text, k) for text, k in zip(texts, keep, strict=True)]


def oversize_finding(total_chars: int, policy: GuardrailPolicy) -> Finding:
    return Finding(
        type=FindingType.OBFUSCATION,
        severity=Severity.MEDIUM,
        rule_id=OVERSIZE_RULE_ID,
        confidence=1.0,
        source=ContentSource.USER,
        action=_ACTION_FOR_DECISION[policy.on_oversize],
        meta={
            "truncated": "1",
            "chars": str(total_chars),
            "limit": str(policy.max_inspect_chars),
        },
    )
