import random

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from guardrails.pii.vault import PLACEHOLDER_RE
from guardrails.stream.sliding_window import MAX_HOLD, WINDOW, SlidingWindowRedactor
from tests.unit.guardrails.hypothesis_examples import examples
from tests.unit.guardrails.secrets_corpus import B64, rand
from tests.unit.guardrails.test_stream_redactor import (
    CARD,
    FILL,
    KEY_VALUE,
    NEW_EMAIL,
    chop,
    make_vault,
    whole,
)

CAP = 500
BLOB = "A1b2" * 400  # 1,600 visible characters, no spaces at all, far over the cap


def kinds(text: str) -> list[str]:
    return [m["kind"] for m in PLACEHOLDER_RE.finditer(text)]


def run(parts: list[str], *, cap: int = CAP) -> str:
    redactor = SlidingWindowRedactor(make_vault(), max_hold=cap)
    out = ""
    for part in parts:
        out += redactor.feed(part)
        assert redactor.held <= cap  # memory stays bounded at every step
    return out + redactor.flush().text


@pytest.mark.parametrize("size", [1, 7, 40])
def test_a_word_longer_than_the_cap_is_hidden_and_memory_stays_bounded(size: int) -> None:
    out = run(chop(f"start {BLOB} end", [size]))
    assert out.startswith("start ")
    assert out.endswith(" end")
    assert "A1b2A1b2" not in out
    assert kinds(out) == ["SECRET"]


@pytest.mark.parametrize("size", [1, 5, 40])
def test_a_secret_inside_an_overflowing_word_is_never_visible(size: int) -> None:
    text = f"x {'Q' * 700}{KEY_VALUE}{'Q' * 700} y"
    out = run(chop(text, [size]))
    assert "BBBBBBBB" not in out
    assert "QQQQQQQQ" not in out
    assert out.startswith("x ")
    assert out.endswith(" y")


def test_normal_scanning_resumes_after_the_swallowed_word() -> None:
    out = run(chop(f"a {BLOB} then mail {NEW_EMAIL} and more words follow here", [5]))
    assert kinds(out) == ["SECRET", "EMAIL"]
    assert NEW_EMAIL not in out
    assert out.endswith(" and more words follow here")


def test_the_word_can_end_exactly_at_a_piece_boundary() -> None:
    redactor = SlidingWindowRedactor(make_vault(), max_hold=CAP)
    out = redactor.feed("a ") + redactor.feed(BLOB)
    out += redactor.feed(" tail words here") + redactor.flush().text
    assert "A1b2A1b2" not in out
    assert out.endswith(" tail words here")


def test_the_stream_can_end_in_the_middle_of_an_overflowing_word() -> None:
    redactor = SlidingWindowRedactor(make_vault(), max_hold=CAP)
    out = redactor.feed("a " + BLOB[:900]) + redactor.feed(BLOB[900:1200])
    flushed = redactor.flush()
    assert flushed.text == ""
    assert "A1b2A1b2" not in out
    assert kinds(out) == ["SECRET"]


def test_an_endless_private_key_is_never_shown() -> None:
    kind = "RSA PRIVATE KEY"
    lines = [rand(random.Random(i), B64, 64) for i in range(40)]  # no END marker
    text = f"my key:\n-----BEGIN {kind}-----\n" + "\n".join(lines)
    out = run(chop(text, [9]))
    for line in lines:
        assert line not in out


def test_the_cap_must_be_larger_than_the_window() -> None:
    with pytest.raises(ValueError, match="max_hold"):
        SlidingWindowRedactor(make_vault(), max_hold=WINDOW)
    assert MAX_HOLD > WINDOW


def test_held_counts_the_characters_being_held_back() -> None:
    redactor = SlidingWindowRedactor(make_vault())
    assert redactor.held == 0
    redactor.feed("hello world")
    assert redactor.held == len("hello world")
    redactor.flush()
    assert redactor.held == 0


_FRAGMENTS = st.sampled_from(
    [NEW_EMAIL, CARD, KEY_VALUE, BLOB[:300], "A1b2" * 40, "hello", " ", "\n", "-", "x", "9"]
)


@settings(deadline=None, max_examples=examples(60))
@given(
    core=st.lists(_FRAGMENTS, min_size=1, max_size=12).map("".join),
    sizes=st.lists(st.integers(1, 80), min_size=1, max_size=40),
)
def test_with_a_small_cap_the_stream_never_shows_more_than_the_one_shot(
    core: str, sizes: list[int]
) -> None:
    text = f"{FILL} {core} {FILL}"
    out = run(chop(text, sizes), cap=300)
    expected = whole(text)
    for value in (NEW_EMAIL, CARD, KEY_VALUE):
        assert value not in out or value in expected


def _straddle_text(blocks: int) -> str:
    """A long unbroken run, then values glued to it.

    When the run passes the hold-back cap, the overflow fail-safe hides it. A value that
    STARTS inside the run and continues after it (a card with spaces, an email glued to the
    card) used to leak its tail, because only detections starting after the cut were hidden.
    """
    return f"{FILL} {'A1b2' * blocks}{NEW_EMAIL}{CARD}{NEW_EMAIL} {FILL}"


@pytest.mark.parametrize("size", [1, 3, 17, 80, 10_000])
def test_a_value_that_straddles_the_overflow_boundary_is_hidden_with_a_small_cap(
    size: int,
) -> None:
    text = _straddle_text(100)  # a 400-character run, over the cap of 300
    out = run(chop(text, [size]), cap=300)
    expected = whole(text)
    for value in (NEW_EMAIL, CARD):
        assert value not in out or value in expected
    assert "1111 1111" not in out  # no part of the card is left visible


def test_a_value_that_straddles_the_overflow_boundary_is_hidden_at_the_default_cap() -> None:
    from guardrails.pii.vault import Vault
    from guardrails.stream.sliding_window import MAX_HOLD, SlidingWindowRedactor

    text = _straddle_text(MAX_HOLD // 4 + 50)  # a run longer than the default cap
    tail_start = text.index(NEW_EMAIL)
    pieces = [text[i : i + 500] for i in range(0, tail_start, 500)] + list(text[tail_start:])
    redactor = SlidingWindowRedactor(Vault(), max_hold=MAX_HOLD)
    out = "".join(redactor.feed(piece) for piece in pieces) + redactor.flush().text
    expected = whole(text)
    for value in (NEW_EMAIL, CARD):
        assert value not in out or value in expected
    assert "1111 1111" not in out
