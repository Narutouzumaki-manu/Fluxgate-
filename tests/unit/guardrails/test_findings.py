import random

import pytest

from guardrails.detection import Detection
from guardrails.findings import SEVERITY, finding_from_detection, masked_preview
from shared.contracts.enums import (
    ContentSource,
    RedactionAction,
    Severity,
)
from shared.contracts.enums import (
    FindingType as T,
)
from tests.unit.guardrails.secrets_corpus import PROVIDER_MAKERS

KEY_VALUE = "gsk_" + "B" * 24  # fake, built from pieces
SLACK = "xoxb-" + "1" * 12 + "-" + "h" * 12


@pytest.mark.parametrize(
    ("kind", "value", "expected"),
    [
        (T.PII_EMAIL, "bob.smith@example.org", "b***@e*****.org"),
        (T.PII_EMAIL, "bob\u200b.smith@example.org", "b***@e*****.org"),
        (T.PII_EMAIL, "a@b.io", "a***@b*****.io"),
        (T.PII_EMAIL, "not-an-email", "***@***"),
        (T.PII_PHONE, "+91 98765 43210", "+XX XXXXX X3210"),
        (T.PII_PHONE, "9876543210", "XXXXXX3210"),
        (T.PII_AADHAAR, "2345 6789 0123", "XXXX XXXX 0123"),
        (T.PII_CARD, "4111 1111 1111 1111", "XXXX XXXX XXXX 1111"),
        (T.PII_CARD, "4111-1111-1111-1111", "XXXX-XXXX-XXXX-1111"),
        (T.PII_PAN, "ABCPE1234F", "XXXXX1234X"),
        (T.PII_PAN, "abcpe1234f", "XXXXX1234X"),
        (T.SECRET_PRIVATE_KEY, "anything at all", "[private key]"),
        (T.SECRET_API_KEY, KEY_VALUE, "gsk_********BBBB"),
        (T.SECRET_API_KEY, "AKIA" + "IOSFODNN7EXAMPLE", "AKIA********MPLE"),
        (T.SECRET_TOKEN, SLACK, "xoxb-********hhhh"),
        (T.SECRET_API_KEY, "Zq4Mw7Hx", "********"),
        (T.SECRET_HIGH_ENTROPY, "kQzPmWxRv" + "TnLhYdFsG" + "bJcAeUiO7", "********UiO7"),
        (T.CUSTOM, "[[FG:", None),
        (T.PROMPT_INJECTION, "ignore previous", None),
    ],
)
def test_masked_previews(kind: T, value: str, expected: str | None) -> None:
    assert masked_preview(kind, value) == expected


def test_an_overlong_preview_is_clipped_to_the_contract_limit() -> None:
    preview = masked_preview(T.PII_EMAIL, "a@b." + "c" * 100)
    assert preview is not None
    assert len(preview) == 64


@pytest.mark.parametrize("fmt", sorted(PROVIDER_MAKERS))
def test_secret_previews_show_at_most_a_public_prefix_and_four_trailing_characters(
    fmt: str,
) -> None:
    rng = random.Random(f"preview-{fmt}")
    for _ in range(50):
        value = PROVIDER_MAKERS[fmt][1](rng)
        preview = masked_preview(T.SECRET_API_KEY, value)
        assert preview is not None
        assert len(preview) <= 64
        assert preview.endswith(value[-4:])
        for i in range(10, len(value) - 8):  # the random part, minus the last 4 characters
            assert value[i : i + 5] not in preview


def test_severity_follows_the_table_and_unknown_types_default_to_medium() -> None:
    assert SEVERITY[T.SECRET_PRIVATE_KEY] == Severity.CRITICAL
    assert SEVERITY[T.PII_EMAIL] == Severity.LOW
    unknown = Detection(T.PROMPT_INJECTION, "r", 0, 3, 0.5)
    assert finding_from_detection(unknown, None).severity == Severity.MEDIUM


def test_a_finding_carries_everything_but_the_value() -> None:
    d = Detection(T.PII_EMAIL, "PII-EMAIL-001", 10, 31, 0.95)
    finding = finding_from_detection(d, "bob.smith@example.org")
    assert (finding.type, finding.severity) == (T.PII_EMAIL, Severity.LOW)
    assert (finding.rule_id, finding.confidence) == ("PII-EMAIL-001", 0.95)
    assert finding.source == ContentSource.RESPONSE
    assert finding.span == (10, 31)
    assert finding.action == RedactionAction.REDACT
    assert finding.masked_preview == "b***@e*****.org"
    assert finding.meta == {}
    assert "smith" not in finding.model_dump_json()


def test_source_message_index_and_extra_notes_can_be_set() -> None:
    d = Detection(T.PII_PHONE, "r", 0, 10, 0.7)
    finding = finding_from_detection(
        d, "9876543210", source=ContentSource.USER, message_index=2, meta={"k": "v"}
    )
    assert finding.source == ContentSource.USER
    assert finding.message_index == 2
    assert finding.meta == {"k": "v"}


def test_never_restore_is_recorded_in_the_notes() -> None:
    d = Detection(T.PII_EMAIL, "r", 0, 6, 0.9, never_restore=True)
    assert finding_from_detection(d, "a@b.io").meta == {"never_restore": "1"}


def test_no_value_means_no_preview() -> None:
    d = Detection(T.SECRET_TOKEN, "r", 0, 9, 1.0)
    assert finding_from_detection(d, None).masked_preview is None
