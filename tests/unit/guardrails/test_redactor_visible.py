"""sanitize_text reports the detections it left visible (M1-8 step 3b-2)."""

from __future__ import annotations

from itertools import pairwise

from guardrails.detection import Detection
from guardrails.pii.redactor import RedactionResult, sanitize_text, scan_text
from guardrails.pii.vault import Vault
from shared.contracts.enums import FindingType

EMAIL = "alice@example.com"
PHONE = "+91 9876543210"
TEXT = f"Mail {EMAIL} or call {PHONE} today."


def _only_emails(d: Detection) -> bool:
    return d.type is FindingType.PII_EMAIL


def _digits(text: str, d: Detection) -> str:
    return "".join(ch for ch in text[d.start : d.end] if ch.isdigit())


def test_default_redacts_everything_so_nothing_is_left_visible() -> None:
    result = sanitize_text(TEXT, Vault())
    assert result.visible == ()
    assert result.redacted


def test_a_value_the_callback_declines_is_reported_as_visible() -> None:
    result = sanitize_text(TEXT, Vault(), should_redact=_only_emails)
    assert EMAIL not in result.text
    assert PHONE in result.text
    assert [d.type for d in result.redacted] == [FindingType.PII_EMAIL]
    assert [d.type for d in result.visible] == [FindingType.PII_PHONE]
    (phone,) = result.visible
    assert _digits(TEXT, phone).endswith("9876543210")


def test_visible_offsets_point_into_the_original_text_with_hidden_characters() -> None:
    text = f"x {EMAIL} y +91 98765\u200b43210 z"
    result = sanitize_text(text, Vault(), should_redact=_only_emails)
    (phone,) = result.visible
    assert "\u200b" in text[phone.start : phone.end]
    assert _digits(text, phone).endswith("9876543210")


def test_nothing_visible_when_nothing_is_found() -> None:
    text = "The shop opens at nine."
    assert sanitize_text(text, Vault(), should_redact=_only_emails) == RedactionResult(text, (), ())


def test_everything_declined_leaves_the_text_untouched() -> None:
    result = sanitize_text(TEXT, Vault(), should_redact=lambda d: False)
    assert result.text == TEXT
    assert result.redacted == ()
    assert {d.type for d in result.visible} == {FindingType.PII_EMAIL, FindingType.PII_PHONE}
    starts = [d.start for d in result.visible]
    assert starts == sorted(starts)


def test_should_redact_is_called_once_per_detection() -> None:
    calls: list[Detection] = []

    def spy(d: Detection) -> bool:
        calls.append(d)
        return d.type is FindingType.PII_EMAIL

    sanitize_text(TEXT, Vault(), should_redact=spy)
    assert len(calls) == len(scan_text(TEXT)[1])
    assert len({(d.start, d.end) for d in calls}) == len(calls)


def test_visible_and_redacted_spans_do_not_overlap() -> None:
    text = f"{EMAIL} {PHONE} bob@example.org +91 9123456780"
    result = sanitize_text(text, Vault(), should_redact=_only_emails)
    spans = sorted((d.start, d.end) for d in (*result.redacted, *result.visible))
    assert all(0 <= s < e <= len(text) for s, e in spans)
    assert all(a_end <= b_start for (_, a_end), (b_start, _) in pairwise(spans))
