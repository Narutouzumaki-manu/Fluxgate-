import pytest
from hypothesis import given
from hypothesis import strategies as st

from guardrails.detection import Detection, resolve_overlaps
from guardrails.pii.detectors import detect_aadhaar
from guardrails.pii.redactor import sanitize_text
from guardrails.pii.validators import is_valid_aadhaar, is_valid_verhoeff
from guardrails.pii.vault import Vault
from shared.contracts.enums import FindingType as T
from tests.unit.guardrails.pii_helpers import make_aadhaar, spaced

KEY = "gsk_" + "B" * 24  # fake


def test_a_key_inside_an_email_is_never_restored() -> None:
    vault = Vault()
    result = sanitize_text(KEY + "@example.com", vault, restorable=lambda _t: True)
    assert KEY not in result.text
    assert KEY not in vault.restore(result.text)


def test_a_guess_overlapping_pii_keeps_the_type_but_is_never_restored() -> None:
    pii = Detection(T.PII_AADHAAR, "a", 0, 14, 0.95)
    guess = Detection(T.SECRET_HIGH_ENTROPY, "g", 10, 30, 0.5)
    for items in ([pii, guess], [guess, pii]):
        [merged] = resolve_overlaps(items)
        assert (merged.type, merged.start, merged.end) == (T.PII_AADHAAR, 0, 30)
        assert merged.never_restore


@pytest.mark.parametrize(
    ("before", "after"), [("", "hello"), ("id", ""), ("", " 2024"), ("7 ", "")]
)
def test_aadhaar_next_to_other_text_is_found(before: str, after: str) -> None:
    value = spaced(make_aadhaar(5))
    spans = [(d.start, d.end) for d in detect_aadhaar(before + value + after)]
    assert (len(before), len(before) + len(value)) in spans


def test_part_of_a_longer_number_is_not_aadhaar() -> None:
    digits = make_aadhaar(5)
    assert detect_aadhaar("1" + digits) == []
    assert detect_aadhaar(digits + "1") == []


def test_overlapping_aadhaar_candidates_become_one_span() -> None:
    text = "4111 4111 4111 4111"
    assert [(d.start, d.end) for d in detect_aadhaar(text)] == [(0, len(text))]


@given(st.from_regex(r"[2-9][0-9]{11}", fullmatch=True))
def test_fast_aadhaar_check_agrees_with_plain_verhoeff(digits: str) -> None:
    assert is_valid_aadhaar(digits) == is_valid_verhoeff(digits)
