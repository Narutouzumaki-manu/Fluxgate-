"""One-shot redaction of a model's answer (M1-5 step 1).

This is the REFERENCE the streaming redactor must match for every chunking: scan for NEW
sensitive values, hide them with non-restorable placeholders, then restore the placeholders
the vault allows. Scan first and restore after, so restored values are not found and hidden
again. Valid placeholders the model echoes are expected, so lookalike findings are dropped.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace

from guardrails.detection import Detection
from guardrails.pii.redactor import LOOKALIKE_RULE_ID, redact_spans, scan_text
from guardrails.pii.vault import Vault


def _redact_everything(_: Detection) -> bool:
    return True


@dataclass(frozen=True)
class ResponseTextResult:
    text: str  # what the user receives
    redacted: tuple[Detection, ...]  # new findings that were hidden; offsets in the INPUT text


def redact_response_text(
    text: str,
    vault: Vault,
    *,
    should_redact: Callable[[Detection], bool] = _redact_everything,
) -> ResponseTextResult:
    """Hide new sensitive values in `text`, then restore the placeholders `vault` allows."""
    view, found = scan_text(text)
    chosen = [d for d in found if d.rule_id != LOOKALIKE_RULE_ID and should_redact(d)]
    spans = [
        replace(d, start=start, end=end)
        for d in chosen
        for start, end in [view.original_span(d.start, d.end)]
    ]
    hidden = redact_spans(text, spans, vault)  # new findings are never restorable
    return ResponseTextResult(vault.restore(hidden.text), hidden.redacted)
