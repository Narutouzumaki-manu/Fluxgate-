"""Tests for stream_redactor_for (M1-8 step 6b)."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from guardrails.pii.redactor import placeholder_kind
from guardrails.pii.vault import Vault
from guardrails.response_scan import scan_response_body
from guardrails.stream.policy import stream_redactor_for
from guardrails.stream.sliding_window import SlidingWindowRedactor
from shared.contracts.enums import ContentSource, FindingType, RedactionAction
from shared.contracts.guardrails import GuardrailPolicy
from shared.contracts.openai_models import ChatCompletionChoice, ChatCompletionResponse, ChatMessage
from tests.unit.guardrails.hypothesis_examples import examples

A = RedactionAction
EMAIL = "alice@example.com"
EMAIL_MASK = "a***@e*****.com"
CARD = "4111 1111 1111 1111"  # a public test card number
KEY = "gsk_" + "Zq4Mw7Hx" * 3
FILLER = "The committee met on Monday and reviewed the quarterly figures in detail. " * 3
TEXTS = [
    "Plain prose only, nothing to hide here.",
    f"{FILLER}Write to {EMAIL} today. {FILLER}",
    f"Call +91 9876543210 or mail {EMAIL}. {FILLER}",
    f"{FILLER}Card {CARD} and key {KEY}. {FILLER}",
    f"{EMAIL}{CARD} glued values {KEY}{KEY}",
]


def _policy(action: RedactionAction = A.REDACT) -> GuardrailPolicy:
    return GuardrailPolicy(name="t", version="v", response_scan=action)


def _response(text: str) -> ChatCompletionResponse:
    message = ChatMessage.model_validate({"role": "assistant", "content": text})
    choice = ChatCompletionChoice(index=0, message=message, finish_reason="stop")
    return ChatCompletionResponse(id="r1", created=0, model="m", choices=[choice])


def _non_stream(text: str, policy: GuardrailPolicy, vault: Vault) -> str:
    content = scan_response_body(_response(text), policy, vault).client.choices[0].message.content
    assert isinstance(content, str)
    return content


def _chunks(text: str, sizes: list[int]) -> list[str]:
    pieces, pos, i = [], 0, 0
    while pos < len(text):
        size = sizes[i % len(sizes)]
        pieces.append(text[pos : pos + size])
        pos += size
        i += 1
    return pieces


def _stream(redactor: SlidingWindowRedactor, pieces: list[str]) -> str:
    out = [redactor.feed(piece) for piece in pieces]
    out.append(redactor.flush().text)
    return "".join(out)


def test_it_returns_a_sliding_window_redactor_with_the_given_vault() -> None:
    vault = Vault()
    redactor = stream_redactor_for(_policy(), vault)
    assert isinstance(redactor, SlidingWindowRedactor)
    assert redactor._vault is vault  # the request's vault, so echoed placeholders restore


def test_a_missing_vault_gets_a_fresh_empty_one() -> None:
    redactor = stream_redactor_for(_policy(), None)
    assert isinstance(redactor._vault, Vault)
    assert len(redactor._vault) == 0
    assert EMAIL not in _stream(redactor, _chunks(f"Mail {EMAIL} please", [3]))


@pytest.mark.parametrize("text", TEXTS)
@pytest.mark.parametrize("size", [1, 2, 5, 17, 1000])
def test_the_stream_matches_the_non_stream_scan(text: str, size: int) -> None:
    vault = Vault()
    expected = _non_stream(text, _policy(), vault)  # same vault: same placeholders
    redactor = stream_redactor_for(_policy(), vault)
    assert _stream(redactor, _chunks(text, [size])) == expected


@given(st.lists(st.integers(min_value=1, max_value=40), min_size=1, max_size=20))
@settings(max_examples=examples(100), deadline=None)
def test_any_chunking_matches_the_non_stream_scan(sizes: list[int]) -> None:
    text = TEXTS[3]
    vault = Vault()
    expected = _non_stream(text, _policy(), vault)
    redactor = stream_redactor_for(_policy(), vault)
    assert _stream(redactor, _chunks(text, sizes)) == expected


def test_a_secret_split_at_every_position_never_reaches_the_output() -> None:
    text = f"{FILLER}Use {KEY} now. {FILLER}"
    start = text.index(KEY)
    for cut in range(start - 2, start + len(KEY) + 3):
        out = _stream(stream_redactor_for(_policy(), Vault()), [text[:cut], text[cut:]])
        assert KEY not in out, cut
        assert "Zq4Mw7Hx" not in out, cut


def test_an_echoed_placeholder_is_restored_whatever_the_split() -> None:
    vault = Vault()
    placeholder = vault.placeholder_for(
        placeholder_kind(FindingType.PII_EMAIL), EMAIL, restorable=True
    )
    text = f"Contact {placeholder} for details."
    for cut in range(len(text) + 1):
        redactor = stream_redactor_for(_policy(), vault)
        assert _stream(redactor, [text[:cut], text[cut:]]) == f"Contact {EMAIL} for details."


@pytest.mark.parametrize("action", [A.REDACT, A.BLOCK])
def test_hiding_actions_hide_values_and_report_them(action: RedactionAction) -> None:
    text = f"Write to {EMAIL} today."
    redactor = stream_redactor_for(_policy(action), Vault())
    out = _stream(redactor, _chunks(text, [4]))
    assert EMAIL not in out
    (finding,) = redactor.findings
    assert finding.type is FindingType.PII_EMAIL
    assert finding.source is ContentSource.RESPONSE
    assert finding.masked_preview == EMAIL_MASK
    assert "alice" not in finding.model_dump_json()


@pytest.mark.parametrize("action", [A.WARN, A.ALLOW])
def test_non_hiding_actions_leave_the_text_and_report_nothing(action: RedactionAction) -> None:
    # PINNED LIMIT: a stream does not report WARN findings; the final scan after [DONE] does.
    text = f"Write to {EMAIL} today with key {KEY}."
    redactor = stream_redactor_for(_policy(action), Vault())
    assert _stream(redactor, _chunks(text, [4])) == text
    assert redactor.findings == []
