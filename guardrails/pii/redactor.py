"""Redaction (M1-4 step 2): replace sensitive spans with placeholders.

Detection runs on the normalized view; redaction cuts the ORIGINAL text, using the offset
map from normalize(). Secrets are never restorable, whatever the policy says.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace

from guardrails.detection import Detection, resolve_overlaps
from guardrails.normalize import NormalizedView, normalize
from guardrails.pii.vault import PLACEHOLDER_PREFIX, PLACEHOLDER_RE, Vault
from guardrails.scan import detect_sensitive
from shared.contracts.enums import FindingType

LOOKALIKE_RULE_ID = "FG-LOOKALIKE-001"
UNSCANNED_RULE_ID = "FG-LAYERS-001"
MAX_SCAN_PASSES = 5  # bounded, so a long chain of glued values cannot cause quadratic time

_KIND: dict[FindingType, str] = {
    FindingType.PII_EMAIL: "EMAIL",
    FindingType.PII_PHONE: "PHONE",
    FindingType.PII_AADHAAR: "AADHAAR",
    FindingType.PII_PAN: "PAN",
    FindingType.PII_CARD: "CARD",
    FindingType.SECRET_API_KEY: "KEY",
    FindingType.SECRET_TOKEN: "SECRET",
    FindingType.SECRET_PRIVATE_KEY: "SECRET",
    FindingType.SECRET_HIGH_ENTROPY: "SECRET",
    FindingType.CUSTOM: "CUSTOM",
}
_NEVER_RESTORE = frozenset({"KEY", "SECRET"})


def placeholder_kind(finding_type: FindingType) -> str:
    """The placeholder type for a finding type. Injection findings cannot be redacted."""
    try:
        return _KIND[finding_type]
    except KeyError:
        raise ValueError(f"{finding_type.value} cannot be redacted") from None


def _redact_everything(_: Detection) -> bool:
    return True


def _restore_nothing(_: FindingType) -> bool:
    return False


@dataclass(frozen=True)
class RedactionResult:
    text: str  # the redacted text
    redacted: tuple[Detection, ...]  # what was replaced, with offsets in the ORIGINAL text
    visible: tuple[Detection, ...] = ()  # found but left visible by policy; ORIGINAL offsets

    @property
    def counts(self) -> dict[str, int]:
        """How many of each finding type were redacted, e.g. {'pii_email': 2}."""
        return dict(Counter(d.type.value for d in self.redacted))


def _lookalikes(view_text: str) -> list[Detection]:
    """Literal '[[FG:' in the input could imitate a placeholder, so it is treated as data."""
    found: list[Detection] = []
    pos = 0
    while (i := view_text.find(PLACEHOLDER_PREFIX, pos)) != -1:
        full = PLACEHOLDER_RE.match(view_text, i)
        end = full.end() if full is not None else i + len(PLACEHOLDER_PREFIX)
        found.append(Detection(FindingType.CUSTOM, LOOKALIKE_RULE_ID, i, end, 1.0))
        pos = end
    return found


def _mask(text: str, spans: Sequence[Detection]) -> str:
    """Blank out sorted, non-overlapping spans. Same length, so offsets do not move."""
    pieces: list[str] = []
    pos = 0
    for d in spans:
        pieces.append(text[pos : d.start])
        pieces.append("\n" * (d.end - d.start))
        pos = d.end
    pieces.append(text[pos:])
    return "".join(pieces)


def scan_text(text: str) -> tuple[NormalizedView, list[Detection]]:
    """Normalize, then find everything sensitive. Offsets refer to the normalized view.

    A value glued to another one can be invisible until its neighbour is removed, so we
    blank out what was found and scan again. If values are still turning up after
    MAX_SCAN_PASSES, everything from the first of them to the end is redacted.
    """
    view = normalize(text)
    found = resolve_overlaps([*detect_sensitive(view.text), *_lookalikes(view.text)])
    if not found:
        return view, found
    for _ in range(MAX_SCAN_PASSES - 1):
        hidden = detect_sensitive(_mask(view.text, found))
        if not hidden:
            return view, found
        found = resolve_overlaps([*found, *hidden])
    hidden = detect_sensitive(_mask(view.text, found))
    if hidden:
        start = min(d.start for d in hidden)
        rest = Detection(FindingType.SECRET_TOKEN, UNSCANNED_RULE_ID, start, len(view.text), 1.0)
        found = resolve_overlaps([*found, rest])
    return view, found


def redact_spans(
    original: str,
    spans: Sequence[Detection],
    vault: Vault,
    *,
    restorable: Callable[[FindingType], bool] = _restore_nothing,
) -> RedactionResult:
    """Replace each span (offsets in `original`) with a placeholder from `vault`."""
    resolved = resolve_overlaps(list(spans))
    pieces: list[str] = []
    pos = 0
    for d in resolved:
        if not 0 <= d.start < d.end <= len(original):
            raise ValueError(f"span ({d.start}, {d.end}) is outside the text")
        kind = placeholder_kind(d.type)
        can_restore = False if kind in _NEVER_RESTORE or d.never_restore else restorable(d.type)
        pieces.append(original[pos : d.start])
        pieces.append(
            vault.placeholder_for(kind, original[d.start : d.end], restorable=can_restore)
        )
        pos = d.end
    pieces.append(original[pos:])
    return RedactionResult("".join(pieces), tuple(resolved))


def sanitize_text(
    text: str,
    vault: Vault,
    *,
    should_redact: Callable[[Detection], bool] = _redact_everything,
    restorable: Callable[[FindingType], bool] = _restore_nothing,
) -> RedactionResult:
    """Find everything sensitive in `text` and replace it with placeholders."""
    view, detections = scan_text(text)
    chosen: list[Detection] = []
    left: list[Detection] = []
    for d in detections:
        (chosen if should_redact(d) else left).append(d)

    def to_original(found: list[Detection]) -> list[Detection]:
        return [
            replace(d, start=start, end=end)
            for d in found
            for start, end in [view.original_span(d.start, d.end)]
        ]

    result = redact_spans(text, to_original(chosen), vault, restorable=restorable)
    return replace(result, visible=tuple(to_original(left)))
