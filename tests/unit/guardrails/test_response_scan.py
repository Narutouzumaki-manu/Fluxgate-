"""Tests for scan_response_body and response_decision (M1-8 step 6a)."""

from __future__ import annotations

import json

import pytest

from guardrails.pii.redactor import placeholder_kind
from guardrails.pii.vault import Vault
from guardrails.response_scan import response_decision, scan_response_body
from guardrails.response_text import redact_response_text
from shared.contracts.enums import ContentSource, Decision, FindingType, RedactionAction
from shared.contracts.guardrails import GuardrailPolicy
from shared.contracts.openai_models import (
    ChatCompletionChoice,
    ChatCompletionResponse,
    ChatMessage,
)

A = RedactionAction
EMAIL = "alice@example.com"
EMAIL_MASK = "a***@e*****.com"
CARD = "4111 1111 1111 1111"  # a public test card number
KEY = "gsk_" + "Zq4Mw7Hx" * 3


def _policy(action: RedactionAction = A.REDACT) -> GuardrailPolicy:
    return GuardrailPolicy(name="t", version="v", response_scan=action)


def _message(content: object = None, **extra: object) -> ChatMessage:
    return ChatMessage.model_validate({"role": "assistant", "content": content, **extra})


def _response(*messages: ChatMessage) -> ChatCompletionResponse:
    choices = [
        ChatCompletionChoice(index=i, message=m, finish_reason="stop")
        for i, m in enumerate(messages)
    ]
    return ChatCompletionResponse(id="r1", created=0, model="m", choices=choices)


def _text(response: ChatCompletionResponse, choice: int = 0) -> str:
    content = response.choices[choice].message.content
    assert isinstance(content, str)
    return content


def test_a_clean_answer_is_unchanged() -> None:
    response = _response(_message("The shop opens at nine."))
    result = scan_response_body(response, _policy(), Vault())
    assert result.scanned == response
    assert result.client == response
    assert result.findings == ()
    assert result.redaction_count == 0


def test_a_new_email_is_hidden_in_both_versions_and_reported() -> None:
    text = f"Write to {EMAIL} today."
    result = scan_response_body(_response(_message(text)), _policy(), Vault())
    assert EMAIL not in _text(result.scanned)
    assert _text(result.client) == _text(result.scanned)  # new values are never restorable
    assert result.redaction_count == 1
    (finding,) = result.findings
    assert finding.type is FindingType.PII_EMAIL
    assert finding.action is A.REDACT
    assert finding.source is ContentSource.RESPONSE
    assert finding.message_index == 0
    assert finding.span is not None
    assert text[finding.span[0] : finding.span[1]] == EMAIL
    assert finding.masked_preview == EMAIL_MASK


def test_a_secret_in_the_answer_never_reaches_the_client() -> None:
    result = scan_response_body(_response(_message(f"Use {KEY} now")), _policy(), Vault())
    assert KEY not in _text(result.scanned)
    assert KEY not in _text(result.client)
    assert result.findings[0].type in {FindingType.SECRET_API_KEY, FindingType.SECRET_TOKEN}


def test_an_echoed_placeholder_is_restored_for_the_client_but_not_in_scanned() -> None:
    vault = Vault()
    placeholder = vault.placeholder_for(
        placeholder_kind(FindingType.PII_EMAIL), EMAIL, restorable=True
    )
    result = scan_response_body(_response(_message(f"Contact {placeholder}")), _policy(), vault)
    assert _text(result.scanned) == f"Contact {placeholder}"
    assert _text(result.client) == f"Contact {EMAIL}"
    assert result.findings == ()
    assert result.redaction_count == 0


@pytest.mark.parametrize(
    "text",
    [
        "Plain prose only.",
        f"Mail {EMAIL}.",
        f"Call +91 9876543210 or mail {EMAIL}.",
        f"Card {CARD} and key {KEY}.",
        f"{EMAIL}{CARD}",  # glued values
        f"{KEY}{KEY}",
    ],
)
def test_the_client_version_matches_the_one_shot_reference(text: str) -> None:
    vault = Vault()
    result = scan_response_body(_response(_message(text)), _policy(), vault)
    reference = redact_response_text(text, vault)  # same vault, so same placeholders
    assert _text(result.client) == reference.text


def test_each_choice_is_scanned_and_reports_its_own_index() -> None:
    response = _response(_message("fine"), _message(f"Mail {EMAIL}"), _message(f"Key {KEY}"))
    result = scan_response_body(response, _policy(), Vault())
    assert [f.message_index for f in result.findings] == [1, 2]
    assert _text(result.scanned, 0) == "fine"


def test_text_parts_are_scanned_and_image_parts_are_skipped() -> None:
    parts = [
        {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}},
        {"type": "text", "text": f"Mail {EMAIL}"},
    ]
    result = scan_response_body(_response(_message(parts)), _policy(), Vault())
    (finding,) = result.findings
    assert finding.meta == {"location": "content[1].text"}
    assert finding.span is None
    sent = result.scanned.choices[0].message.content
    assert isinstance(sent, list)
    assert sent[0] == parts[0]
    assert EMAIL not in json.dumps(sent)


def test_tool_call_arguments_and_custom_input_are_scanned() -> None:
    calls = [
        {
            "id": "c1",
            "type": "function",
            "function": {"name": "f", "arguments": json.dumps({"to": EMAIL})},
        },
        {"id": "c2", "type": "custom", "custom": {"name": "g", "input": f"key {KEY}"}},
        {"id": "c3", "type": "function"},
    ]
    result = scan_response_body(_response(_message(None, tool_calls=calls)), _policy(), Vault())
    assert [f.meta["location"] for f in result.findings] == [
        "tool_calls[0].function.arguments",
        "tool_calls[1].custom.input",
    ]
    assert all(f.span is None for f in result.findings)
    sent = result.scanned.choices[0].message.tool_calls
    assert sent is not None
    blob = json.dumps(sent)
    assert EMAIL not in blob
    assert KEY not in blob
    assert sent[0]["id"] == "c1"  # ids are untouched


def test_pinned_limit_json_escaped_values_in_arguments_are_not_found() -> None:
    # PINNED LIMIT (M1-13): arguments are scanned as raw text, not parsed as JSON.
    arguments = '{"to": "alice\\u0040example.com"}'
    call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": arguments}}
    result = scan_response_body(_response(_message(None, tool_calls=[call])), _policy(), Vault())
    assert result.findings == ()


def test_block_policy_hides_the_value_and_blocks() -> None:
    policy = _policy(A.BLOCK)
    result = scan_response_body(_response(_message(f"Mail {EMAIL}")), policy, Vault())
    assert EMAIL not in _text(result.client)
    assert result.findings[0].action is A.BLOCK
    assert response_decision(policy, result.findings) is Decision.BLOCK


def test_warn_policy_leaves_the_value_visible_and_warns() -> None:
    policy = _policy(A.WARN)
    text = f"Mail {EMAIL}"
    result = scan_response_body(_response(_message(text)), policy, Vault())
    assert _text(result.scanned) == text
    assert _text(result.client) == text
    assert result.redaction_count == 0
    (finding,) = result.findings
    assert finding.action is A.WARN
    assert finding.span is not None
    assert response_decision(policy, result.findings) is Decision.WARN


def test_allow_policy_reports_nothing_and_changes_nothing() -> None:
    policy = _policy(A.ALLOW)
    text = f"Mail {EMAIL}"
    result = scan_response_body(_response(_message(text)), policy, Vault())
    assert _text(result.client) == text
    assert result.findings == ()
    assert response_decision(policy, result.findings) is Decision.ALLOW


def test_redact_policy_reports_findings_but_decides_allow() -> None:
    policy = _policy(A.REDACT)
    result = scan_response_body(_response(_message(f"Mail {EMAIL}")), policy, Vault())
    assert result.findings
    assert response_decision(policy, result.findings) is Decision.ALLOW


def test_no_findings_means_allow_under_every_action() -> None:
    for action in RedactionAction:
        assert response_decision(_policy(action), []) is Decision.ALLOW


def test_the_callers_response_is_not_modified() -> None:
    response = _response(_message(f"Mail {EMAIL} and {KEY}"))
    before = response.model_copy(deep=True)
    scan_response_body(response, _policy(), Vault())
    assert response == before


def test_findings_never_contain_raw_values() -> None:
    result = scan_response_body(_response(_message(f"{EMAIL} {CARD} {KEY}")), _policy(), Vault())
    assert len(result.findings) == result.redaction_count
    blob = " ".join(f.model_dump_json() for f in result.findings)
    for raw in (EMAIL, CARD, KEY, "alice"):
        assert raw not in blob
