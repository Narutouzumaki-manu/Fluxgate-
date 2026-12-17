"""Turn detections into contract Findings (M1-5 step 5).

A Finding never contains the raw value: only a type-specific mask. For secrets that is a
known PUBLIC prefix plus at most the last 4 characters (TRD A4.3).
"""

from __future__ import annotations

from guardrails.detection import Detection
from shared.contracts.enums import ContentSource, FindingType, RedactionAction, Severity
from shared.contracts.guardrails import Finding

SEVERITY: dict[FindingType, Severity] = {
    FindingType.PII_EMAIL: Severity.LOW,
    FindingType.PII_PHONE: Severity.LOW,
    FindingType.PII_AADHAAR: Severity.HIGH,
    FindingType.PII_PAN: Severity.HIGH,
    FindingType.PII_CARD: Severity.HIGH,
    FindingType.SECRET_API_KEY: Severity.HIGH,
    FindingType.SECRET_TOKEN: Severity.HIGH,
    FindingType.SECRET_PRIVATE_KEY: Severity.CRITICAL,
    FindingType.SECRET_HIGH_ENTROPY: Severity.MEDIUM,
    FindingType.CUSTOM: Severity.LOW,
}

# The fixed, public beginnings of provider keys. Anything after them is random.
_PUBLIC_PREFIXES = (
    "sk-or-v1-", "sk-ant-", "sk-proj-", "nvapi-", "fgx-", "gsk_", "AKIA", "ASIA", "AIza",
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-",
)  # fmt: skip
_MAX_PREVIEW = 64  # the contract's limit


def _visible_ascii(value: str, *, keep_space: bool) -> str:
    """Drop hidden and non-ASCII characters, so a mask never shows or counts them."""
    return "".join(
        ch for ch in value if ch.isascii() and ch.isprintable() and (keep_space or ch != " ")
    )


def _mask_keep_last(value: str, keep: int) -> str:
    """Replace letters and digits with X except the last `keep`; keep separators."""
    out: list[str] = []
    seen = 0
    for ch in reversed(_visible_ascii(value, keep_space=True)):
        if ch.isalnum():
            out.append(ch if seen < keep else "X")
            seen += 1
        else:
            out.append(ch)
    return "".join(reversed(out))


def _mask_email(value: str) -> str:
    local, at, domain = _visible_ascii(value, keep_space=False).partition("@")
    label, dot, tld = domain.rpartition(".")
    if not (local and at and label and dot and tld):
        return "***@***"
    return f"{local[0]}***@{label[0]}*****.{tld}"


def _mask_pan(value: str) -> str:
    return "".join("X" if ch.isalpha() else ch for ch in _visible_ascii(value, keep_space=False))


def _mask_secret(value: str) -> str:
    clean = _visible_ascii(value, keep_space=False)
    if len(clean) < 16:
        return "*" * 8  # too short to show anything
    prefix = next((p for p in _PUBLIC_PREFIXES if clean.startswith(p)), "")
    return f"{prefix}{'*' * 8}{clean[-4:]}"


def masked_preview(finding_type: FindingType, value: str) -> str | None:
    """A short, safe description of `value`, or None if the type has no preview."""
    if finding_type == FindingType.PII_EMAIL:
        preview = _mask_email(value)
    elif finding_type in (FindingType.PII_PHONE, FindingType.PII_AADHAAR, FindingType.PII_CARD):
        preview = _mask_keep_last(value, 4)
    elif finding_type == FindingType.PII_PAN:
        preview = _mask_pan(value)
    elif finding_type == FindingType.SECRET_PRIVATE_KEY:
        preview = "[private key]"
    elif finding_type in (
        FindingType.SECRET_API_KEY,
        FindingType.SECRET_TOKEN,
        FindingType.SECRET_HIGH_ENTROPY,
    ):
        preview = _mask_secret(value)
    else:
        return None
    return preview[:_MAX_PREVIEW]


def finding_from_detection(
    d: Detection,
    value: str | None,
    *,
    source: ContentSource = ContentSource.RESPONSE,
    message_index: int | None = None,
    meta: dict[str, str] | None = None,
    action: RedactionAction = RedactionAction.REDACT,
) -> Finding:
    """The contract Finding for a redacted detection. `value` is used only to build the mask."""
    notes = dict(meta or {})
    if d.never_restore:
        notes["never_restore"] = "1"
    return Finding(
        type=d.type,
        severity=SEVERITY.get(d.type, Severity.MEDIUM),
        rule_id=d.rule_id,
        confidence=d.confidence,
        source=source,
        message_index=message_index,
        span=(d.start, d.end),
        masked_preview=None if value is None else masked_preview(d.type, value),
        action=action,
        meta=notes,
    )
