"""Stream redactor properties (M1-5 step 3): hold for every chunking, at every moment."""

from collections.abc import Sequence
from itertools import pairwise

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from guardrails.stream.sliding_window import WINDOW, SlidingWindowRedactor
from tests.unit.guardrails.hypothesis_examples import examples
from tests.unit.guardrails.test_stream_redactor import (
    CARD,
    CASES,
    FILL,
    KEY_VALUE,
    NEW_EMAIL,
    USER_EMAIL,
    USER_PLACEHOLDER,
    make_vault,
    padded,
    whole,
)

HIDDEN_CARDS = (CARD * 8).replace(" ", "\u200b ")  # a hidden character at every space
ALL_CASES = {**CASES, "hidden_cards": (f"cards {HIDDEN_CARDS} ok", [CARD])}


def check_every_moment(parts: Sequence[str]) -> None:
    """Whatever has been emitted so far must be the start of the one-shot answer."""
    expected = whole("".join(parts))
    redactor = SlidingWindowRedactor(make_vault())
    emitted = ""
    for part in parts:
        emitted += redactor.feed(part)
        assert expected.startswith(emitted)
    assert emitted + redactor.flush().text == expected


def split_at(text: str, points: Sequence[int]) -> list[str]:
    edges = [0, *sorted(points), len(text)]
    return [text[a:b] for a, b in pairwise(edges)]


@pytest.mark.parametrize("name", sorted(ALL_CASES))
def test_one_character_at_a_time_never_emits_anything_wrong(name: str) -> None:
    core, hidden = ALL_CASES[name]
    text = padded(core)
    check_every_moment(list(text))
    for value in hidden:
        assert value not in whole(text)


@pytest.mark.parametrize("name", sorted(ALL_CASES))
def test_a_split_at_any_position_is_safe(name: str) -> None:
    core, _ = ALL_CASES[name]
    text = padded(core)
    # The second piece is one window long, so the first cut falls at every position in turn.
    for i in range(1, len(text)):
        check_every_moment(split_at(text, [i, min(i + WINDOW, len(text))]))


def test_a_split_placeholder_is_restored_exactly_once() -> None:
    text = padded(f"write to {USER_PLACEHOLDER} now")
    start = text.index(USER_PLACEHOLDER)
    for i in range(start + 1, start + len(USER_PLACEHOLDER)):
        redactor = SlidingWindowRedactor(make_vault())
        out = redactor.feed(text[:i]) + redactor.feed(text[i:]) + redactor.flush().text
        assert out.count(USER_EMAIL) == 1
        assert "[[FG:" not in out


_WORDS = st.sampled_from(["the", "model", "answers", "in", "plain", "words.", "\n"])


@settings(deadline=None, max_examples=examples(50))
@given(words=st.lists(_WORDS, min_size=20, max_size=120), size=st.integers(1, 40))
def test_plain_text_is_never_held_much_longer_than_the_window(words: list[str], size: int) -> None:
    text = " ".join(words)
    redactor = SlidingWindowRedactor(make_vault())
    emitted = 0
    for start in range(0, len(text), size):
        emitted += len(redactor.feed(text[start : start + size]))
        fed = min(start + size, len(text))
        assert fed - emitted <= WINDOW + 9  # the window, one word and a space


_FRAGMENTS = st.sampled_from(
    [
        NEW_EMAIL,
        CARD,
        CARD.replace(" ", ""),
        KEY_VALUE,
        "+91 98765 43210",
        USER_PLACEHOLDER,
        "[[FG:",
        "\u200b",
        "hello",
        FILL[:45],
        " ",
        "\n",
        "-",
        "+",
        ".",
        "x",
        "9",
    ]
)


@settings(deadline=None, max_examples=examples(300))
@given(
    core=st.lists(_FRAGMENTS, min_size=1, max_size=14).map("".join),
    data=st.data(),
)
def test_random_text_and_random_splits_are_safe_at_every_moment(
    core: str, data: st.DataObject
) -> None:
    text = padded(core)
    points = data.draw(st.lists(st.integers(0, len(text)), max_size=30))
    check_every_moment(split_at(text, points))
