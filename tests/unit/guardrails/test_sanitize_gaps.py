import json
from pathlib import Path

from guardrails.pii.vault import Vault
from guardrails.policy import load_policy
from guardrails.sanitize import sanitize_request
from shared.contracts.enums import FindingType as T
from shared.contracts.enums import RedactionAction as A
from shared.contracts.guardrails import GuardrailPolicy, TypePolicy
from shared.contracts.openai_models import ChatCompletionRequest, ChatMessage

POLICIES_DIR = Path(__file__).resolve().parents[3] / "config" / "policies"
DEFAULT = load_policy("default", POLICIES_DIR)
EMAIL = "priya.k@example.com"
CARD = "4111111111111111"  # a public test number


def sanitized(msg: ChatMessage, policy: GuardrailPolicy = DEFAULT) -> ChatMessage:
    request = ChatCompletionRequest(model="fluxgate-default", messages=[msg])
    return sanitize_request(request, policy, Vault()).request.messages[0]


def arguments_after(raw: str) -> str:
    call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": raw}}
    out = sanitized(ChatMessage(role="assistant", content=None, tool_calls=[call]))
    assert out.tool_calls is not None
    return str(out.tool_calls[0]["function"]["arguments"])


def test_a_card_sent_as_a_json_number_is_redacted() -> None:
    out = arguments_after(f'{{"card": {CARD}, "all": [{CARD}]}}')
    assert CARD not in out
    json.loads(out)


def test_ordinary_values_are_left_byte_for_byte() -> None:
    raw = '{"count": 3, "ratio": 0.5, "ok": true, "none": null}'
    assert arguments_after(raw) == raw


def test_a_duplicate_key_cannot_hide_a_value() -> None:
    out = arguments_after(f'{{"to": "{EMAIL}", "to": "x"}}')
    assert json.loads(out) == {"to": "x"}


def test_a_secret_merged_into_pii_is_redacted_when_that_pii_only_warns() -> None:
    warn = DEFAULT.model_copy(
        update={"pii": {**DEFAULT.pii, T.PII_EMAIL: TypePolicy(action=A.WARN)}}
    )
    pan = "ABCPE1234F"
    out = sanitized(ChatMessage(role="user", content=EMAIL + pan + pan + EMAIL), warn)
    assert pan not in str(out.content)
