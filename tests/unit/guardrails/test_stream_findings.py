from guardrails.stream.sliding_window import OVERFLOW_RULE_ID, SlidingWindowRedactor
from shared.contracts.enums import FindingType as T
from shared.contracts.guardrails import Finding
from tests.unit.guardrails.test_stream_redactor import (
    CARD,
    FILL,
    KEY_VALUE,
    NEW_EMAIL,
    USER_EMAIL,
    USER_PLACEHOLDER,
    chop,
    make_vault,
    padded,
)

BLOB = "A1b2" * 400  # 1,600 characters with no spaces, far over a small cap


def stream_findings(
    text: str, sizes: list[int], redactor: SlidingWindowRedactor | None = None
) -> list[Finding]:
    if redactor is None:
        redactor = SlidingWindowRedactor(make_vault())
    for part in chop(text, sizes):
        redactor.feed(part)
    flushed = redactor.flush()
    assert flushed.findings == redactor.findings  # the same list, before and after the end
    return flushed.findings


def covered(text: str, finding: Finding) -> str:
    assert finding.span is not None
    return text[finding.span[0] : finding.span[1]]


def test_findings_describe_every_redaction_without_the_value() -> None:
    text = padded(f"mail {NEW_EMAIL} key {KEY_VALUE} card {CARD}")
    found = stream_findings(text, [7])
    assert [f.type for f in found] == [T.PII_EMAIL, T.SECRET_API_KEY, T.PII_CARD]
    assert [covered(text, f) for f in found] == [NEW_EMAIL, KEY_VALUE, CARD]
    assert [f.masked_preview for f in found] == [
        "b***@e*****.org",
        "gsk_********BBBB",
        "XXXX XXXX XXXX 1111",
    ]
    dumped = " ".join(f.model_dump_json() for f in found)
    for value in (NEW_EMAIL, KEY_VALUE, CARD):
        assert value not in dumped


def test_the_findings_do_not_depend_on_how_the_answer_was_chopped() -> None:
    text = padded(f"mail {NEW_EMAIL} key {KEY_VALUE} card {CARD}")
    expected = stream_findings(text, [500])
    for size in (1, 2, 3, 7, 13, 64):
        assert stream_findings(text, [size]) == expected


def test_a_hidden_character_inside_a_value_is_inside_its_span() -> None:
    value = "bob\u200b.smith@example.org"
    text = padded(f"mail {value} now")
    (finding,) = stream_findings(text, [5])
    assert covered(text, finding) == value
    assert finding.masked_preview == "b***@e*****.org"


def test_clean_text_and_restored_placeholders_produce_no_findings() -> None:
    text = padded(f"I will write to {USER_PLACEHOLDER} now")
    assert stream_findings(text, [3]) == []
    assert stream_findings(FILL, [9]) == []


def test_restoring_a_value_leaves_no_finding_and_no_raw_value_in_any_finding() -> None:
    text = padded(f"{USER_PLACEHOLDER} / {NEW_EMAIL}")
    found = stream_findings(text, [4])
    assert [f.type for f in found] == [T.PII_EMAIL]
    assert USER_EMAIL not in found[0].model_dump_json()


def test_the_overflow_fail_safe_is_reported_with_the_whole_hidden_word() -> None:
    text = f"start {BLOB} end"
    capped = SlidingWindowRedactor(make_vault(), max_hold=500)
    (finding,) = stream_findings(text, [5], capped)
    assert finding.rule_id == OVERFLOW_RULE_ID
    assert finding.type == T.SECRET_TOKEN
    assert finding.masked_preview is None
    assert finding.meta == {"overflow": "1", "never_restore": "1"}
    assert finding.span is not None
    start, end = finding.span
    assert start <= 6
    assert end >= 6 + len(BLOB)
    assert text[end : end + 4] == " end"
