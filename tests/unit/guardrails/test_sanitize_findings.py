"""sanitize_request reports findings (M1-8 step 3b-3b)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from guardrails.decision import decide
from guardrails.pii.vault import Vault
from guardrails.policy import load_policy
from guardrails.sanitize import sanitize_request
from shared.contracts.enums import ContentSource, Decision, FindingType, RedactionAction
from shared.contracts.guardrails import GuardrailPolicy, TypePolicy
from shared.contracts.openai_models import ChatCompletionRequest, ChatMessage

A = RedactionAction
POLICIES_DIR = Path(__file__).resolve().parents[3] / "config" / "policies"
DEFAULT = load_policy("default", POLICIES_DIR)
STRICT = load_policy("strict", POLICIES_DIR)
EMAIL = "alice@example.com"
EMAIL_MASK = "a***@e*****.com"
CARD = "4111 1111 1111 1111"  # a public test card number


def _request(*messages: ChatMessage) -> ChatCompletionRequest:
    return ChatCompletionRequest(model="m", messages=list(messages))


def _user(text: str) -> ChatMessage:
    return ChatMessage(role="user", content=text)


def _tool_message(arguments: str) -> ChatMessage:
    call = {
        "id": "call_1",
        "type": "function",
        "function": {"name": "send", "arguments": arguments},
    }
    return ChatMessage(role="assistant", content=None, tool_calls=[call])


def _email_policy(action: RedactionAction) -> GuardrailPolicy:
    return GuardrailPolicy(
        name="t", version="v", pii={FindingType.PII_EMAIL: TypePolicy(action=action)}
    )


def test_a_redacted_email_becomes_a_finding_with_span_and_mask() -> None:
    text = f"Mail {EMAIL} please"
    result = sanitize_request(_request(_user(text)), DEFAULT, Vault())
    (finding,) = result.findings
    assert finding.type is FindingType.PII_EMAIL
    assert finding.action is A.REDACT
    assert finding.source is ContentSource.USER
    assert finding.message_index == 0
    assert finding.span is not None
    assert text[finding.span[0] : finding.span[1]] == EMAIL
    assert finding.masked_preview == EMAIL_MASK
    assert finding.meta == {}
    assert len(result.findings) == result.redaction_count


def test_nothing_found_means_no_findings() -> None:
    result = sanitize_request(_request(_user("The shop opens at nine.")), DEFAULT, Vault())
    assert result.findings == ()


@pytest.mark.parametrize(
    ("role", "source"),
    [
        ("system", ContentSource.SYSTEM),
        ("developer", ContentSource.SYSTEM),
        ("user", ContentSource.USER),
        ("assistant", ContentSource.ASSISTANT),
        ("tool", ContentSource.TOOL),
    ],
)
def test_source_follows_the_message_role(role: str, source: ContentSource) -> None:
    message = ChatMessage.model_validate({"role": role, "content": f"Mail {EMAIL}"})
    (finding,) = sanitize_request(_request(message), DEFAULT, Vault()).findings
    assert finding.source is source


def test_message_index_is_kept() -> None:
    request = _request(_user("hello"), _user(f"Mail {EMAIL}"))
    result = sanitize_request(request, DEFAULT, Vault())
    assert [f.message_index for f in result.findings] == [1]


def test_a_content_part_finding_has_a_location_and_no_span() -> None:
    message = ChatMessage(role="user", content=[{"type": "text", "text": f"Mail {EMAIL}"}])
    (finding,) = sanitize_request(_request(message), DEFAULT, Vault()).findings
    assert finding.span is None
    assert finding.meta == {"location": "content[0].text"}
    assert finding.masked_preview == EMAIL_MASK


def test_a_tool_call_argument_finding_has_a_location_and_no_span() -> None:
    message = _tool_message(json.dumps({"to": EMAIL}))
    result = sanitize_request(_request(message), DEFAULT, Vault())
    (finding,) = result.findings
    assert finding.source is ContentSource.ASSISTANT
    assert finding.span is None
    assert finding.meta == {"location": "tool_calls[0].function.arguments"}
    sent = result.request.messages[0].tool_calls
    assert sent is not None
    assert EMAIL not in json.dumps(sent)


def test_a_failed_json_walk_does_not_leave_duplicate_findings() -> None:
    deep = "[" * 40 + "]" * 40  # deeper than the walker allows
    arguments = '{"a": "' + EMAIL + '", "b": ' + deep + "}"
    result = sanitize_request(_request(_tool_message(arguments)), DEFAULT, Vault())
    assert len(result.findings) == 1
    assert result.redaction_count == 1
    sent = result.request.messages[0].tool_calls
    assert sent is not None
    assert EMAIL not in json.dumps(sent)


def test_a_warn_policy_leaves_the_value_visible_and_reports_it() -> None:
    text = f"Mail {EMAIL}"
    result = sanitize_request(_request(_user(text)), _email_policy(A.WARN), Vault())
    assert result.request.messages[0].content == text
    assert result.redaction_count == 0
    (finding,) = result.findings
    assert finding.action is A.WARN
    assert finding.masked_preview == EMAIL_MASK


def test_an_allow_policy_reports_nothing() -> None:
    text = f"Mail {EMAIL}"
    result = sanitize_request(_request(_user(text)), _email_policy(A.ALLOW), Vault())
    assert result.request.messages[0].content == text
    assert result.findings == ()


def test_a_strict_card_is_a_block_finding_and_decide_blocks() -> None:
    result = sanitize_request(_request(_user(f"Card {CARD} ok")), STRICT, Vault())
    (finding,) = result.findings
    assert finding.type is FindingType.PII_CARD
    assert finding.action is A.BLOCK
    assert CARD not in str(result.request.messages[0].content)
    assert decide(0.0, result.findings, STRICT).decision is Decision.BLOCK


def test_findings_never_contain_raw_values() -> None:
    key = "gsk_" + "Zq4Mw7Hx" * 3
    text = f"{EMAIL} {CARD} {key} +91 9876543210"
    result = sanitize_request(_request(_user(text)), DEFAULT, Vault())
    assert result.findings
    assert len(result.findings) == result.redaction_count
    blob = " ".join(f.model_dump_json() for f in result.findings)
    for raw in (EMAIL, CARD, key, "9876543210", "alice"):
        assert raw not in blob
