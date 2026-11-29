import json
import random
import string
import time
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from guardrails.pii.vault import PLACEHOLDER_RE, Vault
from guardrails.policy import load_policy
from guardrails.sanitize import SanitizedRequest, sanitize_request
from shared.contracts.enums import FindingType as T
from shared.contracts.enums import RedactionAction as A
from shared.contracts.guardrails import TypePolicy
from shared.contracts.openai_models import ChatCompletionRequest, ChatMessage, FluxGateOptions

POLICIES_DIR = Path(__file__).resolve().parents[3] / "config" / "policies"
DEFAULT = load_policy("default", POLICIES_DIR)
STRICT = load_policy("strict", POLICIES_DIR)
KEY_VALUE = "gsk_" + "B" * 24  # fake, built from pieces
EMAIL = "priya.k@example.com"
CARD = "4111 1111 1111 1111"  # a public test number
RANDOM_ID = "call_" + "".join(
    random.Random(3).choice(string.ascii_letters + string.digits) for _ in range(24)
)


def user(text: str | None) -> ChatMessage:
    return ChatMessage(role="user", content=text)


def req(*messages: ChatMessage, **extra: Any) -> ChatCompletionRequest:
    return ChatCompletionRequest(model="fluxgate-default", messages=list(messages), **extra)


def kinds(text: str) -> list[str]:
    return [m["kind"] for m in PLACEHOLDER_RE.finditer(text)]


def number(text: str) -> str:
    m = PLACEHOLDER_RE.search(text)
    assert m is not None
    return m["n"]


def first_call(out: SanitizedRequest) -> dict[str, Any]:
    calls = out.request.messages[0].tool_calls
    assert calls is not None
    return calls[0]


def assistant_call(call: dict[str, Any]) -> ChatMessage:
    return ChatMessage(role="assistant", content=None, tool_calls=[call])


def function_call(arguments: str) -> dict[str, Any]:
    return {
        "id": RANDOM_ID,
        "type": "function",
        "function": {"name": "send_mail", "arguments": arguments},
    }


# --- messages ---------------------------------------------------------------------------------
def test_every_message_role_is_sanitized_and_repeated_values_share_a_placeholder() -> None:
    request = req(
        ChatMessage(role="system", content=f"Admin mail {EMAIL}"),
        user(f"my key {KEY_VALUE}"),
        ChatMessage(role="assistant", content=f"noted {EMAIL}"),
        ChatMessage(role="tool", content=f"result for {EMAIL}", tool_call_id=RANDOM_ID),
    )
    out = sanitize_request(request, DEFAULT, Vault())
    dumped = out.request.model_dump_json()
    assert EMAIL not in dumped
    assert KEY_VALUE not in dumped
    contents = [str(m.content) for m in out.request.messages]
    assert kinds(contents[0]) == ["EMAIL"]
    assert kinds(contents[1]) == ["KEY"]
    assert number(contents[0]) == number(contents[2]) == number(contents[3])
    assert out.redaction_count == 4
    assert out.counts == {"pii_email": 3, "secret_api_key": 1}
    assert [(i.message_index, i.location) for i in out.items] == [
        (0, "content"),
        (1, "content"),
        (2, "content"),
        (3, "content"),
    ]
    assert out.request.messages[3].tool_call_id == RANDOM_ID


def test_the_original_request_is_not_modified_and_fluxgate_is_removed() -> None:
    request = req(user(EMAIL), fluxgate=FluxGateOptions(cache_scope="demo"))
    out = sanitize_request(request, DEFAULT, Vault())
    assert out.request.fluxgate is None
    assert request.fluxgate is not None
    assert request.messages[0].content == EMAIL


def test_other_request_fields_pass_through() -> None:
    tools = [{"type": "function", "function": {"name": "f"}}]
    request = req(user("hello"), temperature=0.2, tools=tools, foo=1)
    dumped = sanitize_request(request, DEFAULT, Vault()).request.model_dump()
    assert dumped["temperature"] == 0.2
    assert dumped["tools"] == tools
    assert dumped["foo"] == 1
    assert dumped["model"] == "fluxgate-default"


def test_the_clean_request_is_still_a_valid_request() -> None:
    out = sanitize_request(req(user(f"mail {EMAIL}")), DEFAULT, Vault())
    ChatCompletionRequest.model_validate(out.request.model_dump())


def test_empty_none_and_clean_content() -> None:
    request = req(user(None), user(""), user("What is the capital of France?"))
    out = sanitize_request(request, DEFAULT, Vault())
    assert [m.content for m in out.request.messages] == [None, "", "What is the capital of France?"]
    assert out.items == ()


def test_content_parts_are_sanitized_and_images_are_left_alone() -> None:
    image = {"type": "image_url", "image_url": {"url": "https://example.com/x.png"}}
    parts = [
        {"type": "text", "text": f"mail {EMAIL}"},
        image,
        {"type": "input_text", "text": f"also {EMAIL}"},
    ]
    out = sanitize_request(req(ChatMessage(role="user", content=parts)), DEFAULT, Vault())
    content = out.request.messages[0].content
    assert isinstance(content, list)
    assert kinds(content[0]["text"]) == ["EMAIL"]
    assert content[1] == image
    assert kinds(content[2]["text"]) == ["EMAIL"]
    assert [i.location for i in out.items] == ["content[0].text", "content[2].text"]


# --- tool calls ----------------------------------------------------------------------------------
def test_tool_call_arguments_are_sanitized_and_stay_valid_json() -> None:
    args = {"to": EMAIL, "cc": [EMAIL, "x"], "n": 3, "nested": {"k": KEY_VALUE}}
    out = sanitize_request(req(assistant_call(function_call(json.dumps(args)))), DEFAULT, Vault())
    call = first_call(out)
    assert call["id"] == RANDOM_ID  # IDs are never touched
    assert call["function"]["name"] == "send_mail"
    cleaned = json.loads(call["function"]["arguments"])
    assert kinds(cleaned["to"]) == ["EMAIL"]
    assert cleaned["cc"][0] == cleaned["to"]
    assert cleaned["cc"][1] == "x"
    assert cleaned["n"] == 3
    assert kinds(cleaned["nested"]["k"]) == ["KEY"]
    assert EMAIL not in out.request.model_dump_json()
    assert {i.location for i in out.items} == {"tool_calls[0].function.arguments"}


def test_arguments_with_nothing_sensitive_are_left_byte_for_byte() -> None:
    raw = '{"a":  1,   "b": "hello"}'
    out = sanitize_request(req(assistant_call(function_call(raw))), DEFAULT, Vault())
    assert first_call(out)["function"]["arguments"] == raw
    assert out.items == ()


def test_arguments_that_are_not_json_are_sanitized_as_text() -> None:
    out = sanitize_request(req(assistant_call(function_call(f"to: {EMAIL}"))), DEFAULT, Vault())
    cleaned = first_call(out)["function"]["arguments"]
    assert EMAIL not in cleaned
    assert kinds(cleaned) == ["EMAIL"]


def test_absurdly_deep_arguments_are_sanitized_as_text() -> None:
    raw = "[" * 40 + json.dumps(EMAIL) + "]" * 40
    out = sanitize_request(req(assistant_call(function_call(raw))), DEFAULT, Vault())
    assert EMAIL not in first_call(out)["function"]["arguments"]
    assert len(out.items) == 1


def test_custom_tool_input_is_sanitized() -> None:
    call = {"id": RANDOM_ID, "type": "custom", "custom": {"name": "note", "input": f"mail {EMAIL}"}}
    out = sanitize_request(req(assistant_call(call)), DEFAULT, Vault())
    cleaned = first_call(out)
    assert cleaned["id"] == RANDOM_ID
    assert kinds(cleaned["custom"]["input"]) == ["EMAIL"]
    assert cleaned["custom"]["name"] == "note"


def test_a_tool_call_in_an_unknown_shape_is_passed_through() -> None:
    call = {"id": RANDOM_ID, "type": "future_kind"}
    assert first_call(sanitize_request(req(assistant_call(call)), DEFAULT, Vault())) == call


# --- the policy decides ---------------------------------------------------------------------------
def test_warn_leaves_a_value_visible_but_other_types_are_still_redacted() -> None:
    policy = DEFAULT.model_copy(
        update={"pii": {**DEFAULT.pii, T.PII_EMAIL: TypePolicy(action=A.WARN)}}
    )
    out = sanitize_request(req(user(f"{EMAIL} {KEY_VALUE}")), policy, Vault())
    text = str(out.request.messages[0].content)
    assert EMAIL in text
    assert KEY_VALUE not in text


def test_block_actions_are_redacted_too() -> None:
    out = sanitize_request(req(user(f"{CARD} {KEY_VALUE}")), STRICT, Vault())
    text = str(out.request.messages[0].content)
    assert CARD not in text
    assert KEY_VALUE not in text


def test_a_type_missing_from_the_policy_is_redacted() -> None:
    policy = DEFAULT.model_copy(update={"pii": {}})
    out = sanitize_request(req(user(EMAIL)), policy, Vault())
    assert EMAIL not in str(out.request.messages[0].content)


def test_only_types_the_policy_allows_can_be_restored_and_secrets_never() -> None:
    policy = DEFAULT.model_copy(
        update={
            "pii": {
                **DEFAULT.pii,
                T.PII_EMAIL: TypePolicy(action=A.REDACT, restore_in_response=True),
            },
            "secrets": TypePolicy(action=A.REDACT, restore_in_response=True),
        }
    )
    vault = Vault()
    out = sanitize_request(req(user(f"{EMAIL} {KEY_VALUE}")), policy, vault)
    restored = vault.restore(str(out.request.messages[0].content))
    assert EMAIL in restored
    assert KEY_VALUE not in restored


def test_nothing_is_restorable_under_the_default_policy() -> None:
    vault = Vault()
    out = sanitize_request(req(user(EMAIL)), DEFAULT, vault)
    text = str(out.request.messages[0].content)
    assert vault.restore(text) == text


def test_forged_placeholders_are_neutralized_even_if_the_policy_allows_everything() -> None:
    allow = TypePolicy(action=A.ALLOW)
    policy = DEFAULT.model_copy(update={"pii": dict.fromkeys(DEFAULT.pii, allow), "secrets": allow})
    out = sanitize_request(req(user(f"see [[FG: and {EMAIL}")), policy, Vault())
    text = str(out.request.messages[0].content)
    assert EMAIL in text  # allowed, so visible
    assert "[[FG:" not in text.replace(f"[[FG:{'CUSTOM'}", "")  # the forged prefix is gone
    assert kinds(text) == ["CUSTOM"]


# --- properties and speed -----------------------------------------------------------------------
_FRAGMENTS = st.sampled_from(
    [EMAIL, "+91 98765 43210", CARD, "ABCPE1234F", KEY_VALUE, "hello", "world"]
)


@settings(deadline=None, max_examples=50)
@given(st.lists(st.lists(_FRAGMENTS, min_size=1, max_size=6).map(" ".join), min_size=1, max_size=5))
def test_no_sensitive_value_survives_in_any_message(texts: list[str]) -> None:
    out = sanitize_request(req(*[user(t) for t in texts]), DEFAULT, Vault())
    dumped = out.request.model_dump_json()
    for value in (EMAIL, "98765 43210", CARD, "ABCPE1234F", KEY_VALUE):
        assert value not in dumped


def test_a_large_request_finishes_in_reasonable_time() -> None:
    text = ("What is the capital of France? " * 32)[:1000]
    request = req(*[user(text) for _ in range(256)])
    start = time.perf_counter()
    sanitize_request(request, DEFAULT, Vault())
    elapsed = time.perf_counter() - start
    print(f"\n256 messages x 1 KB sanitized in {elapsed:.2f}s")
    assert elapsed < 30.0


@pytest.mark.parametrize(
    "text",
    [
        f"{CARD} {CARD}",  # two cards (found by hypothesis)
        f"{CARD} 123",  # card then CVV
        f"{CARD} 12 27",  # card then expiry
        f"2 {CARD}",  # a number before the card
        f"{CARD} 98765 43210",  # card then phone number
    ],
)
def test_a_card_next_to_other_digits_is_still_redacted(text: str) -> None:
    out = sanitize_request(req(user(text)), DEFAULT, Vault())
    assert CARD not in str(out.request.messages[0].content)
