import random
from collections.abc import Sequence

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from guardrails.pii.vault import Vault, format_placeholder
from guardrails.response_text import redact_response_text
from guardrails.stream.sliding_window import MIN_WINDOW, WINDOW, SlidingWindowRedactor
from shared.contracts.enums import FindingType as T
from tests.unit.guardrails.hypothesis_examples import examples
from tests.unit.guardrails.pii_helpers import make_aadhaar, spaced
from tests.unit.guardrails.secrets_corpus import B64, PROVIDER_MAKERS, rand

USER_EMAIL = "priya.k@example.com"  # in the vault, restorable
NEW_EMAIL = "bob.smith@example.org"  # produced by the model on its own
CARD = "4111 1111 1111 1111"  # a public test number
AADHAAR = spaced(make_aadhaar(5))  # made up, valid check digit
KEY_VALUE = "gsk_" + "B" * 24  # fake, built from pieces
TOKEN32 = "".join(["Zq4Mw7Hx", "P2kL9sVd", "R6tY1cNb", "A8fG3jQe"])
ASSIGN_VALUE = "".join(["Zq4Mw7Hx", "P2kL9sVd", "R6tY1cNb"])
ANTHROPIC = PROVIDER_MAKERS["anthropic"][1](random.Random(2))  # a 108-character key
USER_PLACEHOLDER = format_placeholder("EMAIL", 1, "ab12")

PEM_KIND = "RSA PRIVATE KEY"
PEM_BODY = "\n".join(rand(random.Random(i), B64, 64) for i in range(3))
PEM = f"-----BEGIN {PEM_KIND}-----\n{PEM_BODY}\n-----END {PEM_KIND}-----"

# 180 characters of plain prose; the longest word is 5 letters.
FILL = "The quick brown fox jumps over the lazy dog. " * 4


def padded(core: str) -> str:
    """Put the interesting text in the middle of a stream, with plenty before and after."""
    return f"{FILL}{core} {FILL}"


def chop(text: str, sizes: Sequence[int]) -> list[str]:
    """Cut `text` into pieces, cycling through `sizes`."""
    parts: list[str] = []
    i = k = 0
    while i < len(text):
        size = sizes[k % len(sizes)]
        parts.append(text[i : i + size])
        i += size
        k += 1
    return parts


def make_vault() -> Vault:
    vault = Vault(nonce="ab12")
    vault.placeholder_for("EMAIL", USER_EMAIL, restorable=True)  # placeholder EMAIL:1
    return vault


def streamed(parts: Sequence[str]) -> str:
    redactor = SlidingWindowRedactor(make_vault())
    return "".join(redactor.feed(p) for p in parts) + redactor.flush().text


def whole(text: str) -> str:
    return redact_response_text(text, make_vault()).text


# name -> (text placed in the middle of the stream, values that must not appear in the output)
CASES: dict[str, tuple[str, list[str]]] = {
    "key": (f"key {KEY_VALUE} end", [KEY_VALUE]),
    "long_key": (f"key {ANTHROPIC} end", [ANTHROPIC]),
    "email": (f"contact {NEW_EMAIL} today", [NEW_EMAIL]),
    "hidden_char": ("contact bob\u200b.smith@example.org today", ["example.org"]),
    "card": (f"card {CARD} ok", [CARD]),
    "glued_cards": (f"cards {CARD * 8} ok", [CARD]),
    "phone": ("call +91 98765 43210 now", ["98765 43210"]),
    "aadhaar": (f"id {AADHAAR} ok", [AADHAAR]),
    "pan": ("pan ABCPE1234F ok", ["ABCPE1234F"]),
    "assignment": (f'password: "{ASSIGN_VALUE}" ok', [ASSIGN_VALUE]),
    "bearer": (f"Authorization: Bearer {TOKEN32} ok", [TOKEN32]),
    "pem": (f"my key:\n{PEM}\nthanks", [PEM_BODY.split("\n")[1]]),
    "placeholder": (f"I will write to {USER_PLACEHOLDER} now", []),
    "mixed": (
        f"mail {NEW_EMAIL} key {KEY_VALUE} card {CARD} to {USER_PLACEHOLDER}",
        [NEW_EMAIL, KEY_VALUE, CARD],
    ),
    "cyrillic": ("\u041f\u0440\u0438\u0432\u0435\u0442 mail bob@example.org", ["bob@example.org"]),
}


# --- the engine's basic behaviour ---------------------------------------------------------------
@pytest.mark.parametrize("size", [1, 2, 3, 7, 13, 64, 500])
@pytest.mark.parametrize("name", sorted(CASES))
def test_chunked_stream_equals_the_one_shot_answer_and_hides_the_values(
    name: str, size: int
) -> None:
    core, hidden = CASES[name]
    text = padded(core)
    out = streamed(chop(text, [size]))
    assert out == whole(text)
    for value in hidden:
        assert value not in out


@pytest.mark.parametrize("name", sorted(CASES))
def test_every_two_way_split_near_the_value_gives_the_same_answer(name: str) -> None:
    core, _ = CASES[name]
    text = padded(core)
    expected = whole(text)
    start = len(FILL)
    for i in range(start - 4, start + len(core) + 4):
        assert streamed([text[:i], text[i:]]) == expected, f"split at {i}"


def test_plain_prose_is_released_promptly_and_arrives_unchanged() -> None:
    text = FILL * 3
    redactor = SlidingWindowRedactor(make_vault())
    emitted = ""
    for fed, char in enumerate(text, start=1):
        emitted += redactor.feed(char)
        assert len(emitted) >= fed - WINDOW - 6  # held back: the window plus an unfinished word
    emitted += redactor.flush().text
    assert emitted == text


def test_nothing_is_released_while_only_a_short_text_has_arrived() -> None:
    redactor = SlidingWindowRedactor(make_vault())
    assert redactor.feed("hello world") == ""
    assert redactor.flush().text == "hello world"


def test_empty_stream_and_empty_feeds() -> None:
    redactor = SlidingWindowRedactor(make_vault())
    assert redactor.feed("") == ""
    flushed = redactor.flush()
    assert flushed.text == ""
    assert flushed.findings == []
    assert redactor.findings == []


def test_after_flush_feeding_is_an_error_and_flushing_again_is_harmless() -> None:
    redactor = SlidingWindowRedactor(make_vault())
    redactor.feed("hello")
    assert redactor.flush().text == "hello"
    with pytest.raises(RuntimeError, match="finished"):
        redactor.feed("more")
    assert redactor.flush().text == ""


def test_a_window_that_is_too_small_is_rejected() -> None:
    with pytest.raises(ValueError, match="window"):
        SlidingWindowRedactor(make_vault(), window=MIN_WINDOW - 1)
    SlidingWindowRedactor(make_vault(), window=MIN_WINDOW)


def test_a_larger_window_changes_nothing_about_the_result() -> None:
    text = padded(f"mail {NEW_EMAIL} key {KEY_VALUE}")
    redactor = SlidingWindowRedactor(make_vault(), window=200)
    out = "".join(redactor.feed(p) for p in chop(text, [5])) + redactor.flush().text
    assert out == whole(text)


def test_should_redact_leaves_findings_visible_like_the_one_shot_does() -> None:
    def keep_email(d: object) -> bool:
        return getattr(d, "type", None) != T.PII_EMAIL

    text = padded(f"{NEW_EMAIL} {KEY_VALUE}")
    redactor = SlidingWindowRedactor(make_vault(), should_redact=keep_email)
    out = "".join(redactor.feed(p) for p in chop(text, [3])) + redactor.flush().text
    assert NEW_EMAIL in out
    assert KEY_VALUE not in out
    expected = redact_response_text(text, make_vault(), should_redact=keep_email)
    assert out == expected.text


# --- the real test: any chopping gives the same answer ----------------------------------------
_FRAGMENTS = st.sampled_from(
    [
        NEW_EMAIL,
        CARD,
        KEY_VALUE,
        AADHAAR,
        "+91 98765 43210",
        "Bearer ",
        "password=",
        USER_PLACEHOLDER,
        "[[FG:",
        "\u200b",
        "hello",
        " ",
        "\n",
        "-",
        "x",
        "9",
    ]
)


@settings(deadline=None, max_examples=examples(60))
@given(
    core=st.lists(_FRAGMENTS, min_size=1, max_size=10).map("".join),
    sizes=st.lists(st.integers(1, 60), min_size=1, max_size=40),
)
def test_any_chopping_matches_the_one_shot_answer(core: str, sizes: list[int]) -> None:
    text = padded(core)
    assert streamed(chop(text, sizes)) == whole(text)


CJK = "\u4f60\u597d\u4e16\u754c" * 40  # 160 Chinese characters, no spaces at all


def test_text_without_spaces_is_released_promptly() -> None:
    text = CJK * 4  # 640 characters in one unbroken run
    redactor = SlidingWindowRedactor(make_vault())
    emitted = ""
    for fed, char in enumerate(text, start=1):
        emitted += redactor.feed(char)
        assert len(emitted) >= fed - WINDOW - 6, fed
    assert emitted + redactor.flush().text == text


@pytest.mark.parametrize("size", [1, 3, 7, 50])
def test_values_inside_unspaced_text_are_hidden_and_match_the_one_shot_answer(size: int) -> None:
    text = f"{CJK}{KEY_VALUE}{CJK} mail {NEW_EMAIL}{CJK}"
    out = streamed(chop(text, [size]))
    assert out == whole(text)
    assert KEY_VALUE not in out
    assert NEW_EMAIL not in out
