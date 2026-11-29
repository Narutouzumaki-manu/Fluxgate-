import json
from pathlib import Path
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from guardrails.pii.redactor import placeholder_kind, sanitize_text
from guardrails.pii.vault import Vault, format_placeholder
from guardrails.policy import load_policy
from guardrails.restore import restore_response
from guardrails.sanitize import sanitize_request
from shared.contracts.enums import FindingType as T
from shared.contracts.enums import RedactionAction as A
from shared.contracts.guardrails import TypePolicy
from shared.contracts.openai_models import (
    ChatCompletionChoice,
    ChatCompletionRequest,
    ChatCompletionResponse,
    ChatCompletionUsage,
    ChatMessage,
)
from tests.unit.guardrails.pii_helpers import make_aadhaar, spaced

POLICIES_DIR = Path(__file__).resolve().parents[3] / "config" / "policies"
DEFAULT = load_policy("default", POLICIES_DIR)
EMAIL = "priya.k@example.com"
CARD = "4111 1111 1111 1111"  # a public test number
AADHAAR = spaced(make_aadhaar(5))  # made up, valid check digit
KEY_VALUE = "gsk_" + "B" * 24  # fake, built from pieces
KEY_VALUE_2 = "gsk_" + "C" * 24
FORGED = format_placeholder("EMAIL", 1, "0000")  # a placeholder the attacker made up


def message(content: Any = None, **extra: Any) -> ChatMessage:
    return ChatMessage(role="assistant", content=content, **extra)


def response(*messages: ChatMessage) -> ChatCompletionResponse:
    return ChatCompletionResponse(
        id="chatcmpl-1",
        created=1,
        model="m",
        choices=[
            ChatCompletionChoice(index=i, message=m, finish_reason="stop")
            for i, m in enumerate(messages)
        ],
        usage=ChatCompletionUsage(prompt_tokens=1, completion_tokens=2, total_tokens=3),
    )


def first(out: ChatCompletionResponse) -> ChatMessage:
    return out.choices[0].message


def function_call(arguments: str) -> dict[str, Any]:
    return {"id": "call_1", "type": "function", "function": {"name": "f", "arguments": arguments}}


# --- plain content --------------------------------------------------------------------------------
def test_restorable_placeholders_come_back_in_the_content() -> None:
    vault = Vault()
    p = vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    out = restore_response(response(message(f"Sure, I will write to {p} soon")), vault)
    assert first(out).content == f"Sure, I will write to {EMAIL} soon"


def test_non_restorable_foreign_and_unknown_placeholders_stay_as_they_are() -> None:
    vault = Vault(nonce="ab12")
    secret = vault.placeholder_for("KEY", KEY_VALUE, restorable=False)
    unknown = format_placeholder("EMAIL", 9, "ab12")
    foreign = format_placeholder("EMAIL", 1, "cd34")
    vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    text = f"{secret} {unknown} {foreign}"
    out = restore_response(response(message(text)), vault)
    assert first(out).content == text


def test_the_original_response_is_not_modified() -> None:
    vault = Vault()
    p = vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    original = response(message(f"to {p}"))
    out = restore_response(original, vault)
    assert out is not original
    assert first(original).content == f"to {p}"
    assert first(out).content == f"to {EMAIL}"


def test_other_fields_are_carried_over() -> None:
    vault = Vault()
    vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    out = restore_response(response(message("hello")), vault)
    assert out.id == "chatcmpl-1"
    assert out.model == "m"
    assert out.usage == ChatCompletionUsage(prompt_tokens=1, completion_tokens=2, total_tokens=3)
    assert out.choices[0].finish_reason == "stop"


def test_no_choices_none_content_and_an_empty_vault() -> None:
    vault = Vault()
    empty = ChatCompletionResponse(id="x", created=1, model="m", choices=[])
    assert restore_response(empty, vault).choices == []
    assert first(restore_response(response(message(None)), vault)).content is None
    plain = response(message("nothing to restore"))
    assert restore_response(plain, vault) == plain


def test_every_choice_is_restored() -> None:
    vault = Vault()
    p = vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    out = restore_response(response(message(f"a {p}"), message(f"b {p}")), vault)
    assert [c.message.content for c in out.choices] == [f"a {EMAIL}", f"b {EMAIL}"]


def test_text_parts_are_restored_and_other_parts_are_left_alone() -> None:
    vault = Vault()
    p = vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    image = {"type": "image_url", "image_url": {"url": "https://example.com/x.png"}}
    parts = [{"type": "text", "text": f"to {p}"}, image]
    out = restore_response(response(message(parts)), vault)
    assert first(out).content == [{"type": "text", "text": f"to {EMAIL}"}, image]


# --- tool calls --------------------------------------------------------------------------------
def test_tool_arguments_are_restored_with_json_escaping() -> None:
    vault = Vault()
    awkward = 'say "hi" \\ back\nline'  # quotes, a backslash and a newline
    p = vault.placeholder_for("CUSTOM", awkward, restorable=True)
    q = vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    raw = json.dumps({"q": p, "to": q, "n": 1})
    out = restore_response(response(message(tool_calls=[function_call(raw)])), vault)
    calls = first(out).tool_calls
    assert calls is not None
    assert calls[0]["id"] == "call_1"
    assert json.loads(calls[0]["function"]["arguments"]) == {"q": awkward, "to": EMAIL, "n": 1}


def test_custom_tool_input_is_restored_as_plain_text() -> None:
    vault = Vault()
    p = vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    call = {"id": "call_1", "type": "custom", "custom": {"name": "note", "input": f"mail {p}"}}
    out = restore_response(response(message(tool_calls=[call])), vault)
    calls = first(out).tool_calls
    assert calls is not None
    assert calls[0]["custom"]["input"] == f"mail {EMAIL}"


def test_a_tool_call_in_an_unknown_shape_is_passed_through() -> None:
    vault = Vault()
    vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    call = {"id": "call_1", "type": "future_kind"}
    out = restore_response(response(message(tool_calls=[call])), vault)
    assert first(out).tool_calls == [call]


# --- request -> provider -> answer -> user, all together --------------------------------------
def test_pii_comes_back_but_secrets_do_not_even_if_the_policy_allows_both() -> None:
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
    request = ChatCompletionRequest(
        model="fluxgate-default",
        messages=[ChatMessage(role="user", content=f"email {EMAIL} key {KEY_VALUE}")],
    )
    sent = sanitize_request(request, policy, vault).request
    assert EMAIL not in sent.model_dump_json()
    assert KEY_VALUE not in sent.model_dump_json()
    echoed = str(sent.messages[0].content)  # the model repeats what it was given
    restored = first(restore_response(response(message(f"You said: {echoed}")), vault))
    assert EMAIL in str(restored.content)
    assert KEY_VALUE not in str(restored.content)


# --- properties: restore undoes redaction ------------------------------------------------------
_FRAGMENTS = st.sampled_from(
    [
        EMAIL,
        "+91 98765 43210",
        CARD,
        "ABCPE1234F",
        AADHAAR,
        "hello",
        " ",
        "\n",
        "-",
        "x",
        "\u041f\u0440\u0438\u0432\u0435\u0442",  # Cyrillic text that must survive as typed
        "\u200b",  # zero-width space
        "\uff21",  # full-width A
        "[[FG:",  # a forged placeholder prefix
        FORGED,  # a complete forged placeholder
    ]
)


@settings(deadline=None, max_examples=60)
@given(st.lists(_FRAGMENTS, max_size=12).map("".join))
def test_restore_undoes_redaction_except_for_secrets(text: str) -> None:
    vault = Vault()
    result = sanitize_text(text, vault, restorable=lambda _t: True)
    expected: list[str] = []
    pos = 0
    for d in result.redacted:
        kind = placeholder_kind(d.type)
        if kind in ("KEY", "SECRET") or d.never_restore:
            hidden = vault.placeholder_for(kind, text[d.start : d.end], restorable=False)
            expected += [text[pos : d.start], hidden]
            pos = d.end
    expected.append(text[pos:])
    assert vault.restore(result.text) == "".join(expected)


@settings(deadline=None, max_examples=60)
@given(
    st.lists(st.sampled_from([EMAIL, KEY_VALUE, KEY_VALUE_2, " ", "hello"]), max_size=10).map(
        " ".join
    )
)
def test_secrets_stay_hidden_after_restore_while_pii_comes_back(text: str) -> None:
    vault = Vault()
    result = sanitize_text(text, vault, restorable=lambda _t: True)
    restored = vault.restore(result.text)
    assert KEY_VALUE not in restored
    assert KEY_VALUE_2 not in restored
    assert (EMAIL in text) == (EMAIL in restored)


def test_a_secret_glued_to_emails_leaves_no_part_of_them_visible() -> None:
    pan = "ABCPE1234F"
    text = f"{EMAIL}{pan}{pan}{EMAIL}"
    sent = sanitize_text(text, Vault(), restorable=lambda _t: True).text
    assert "priya" not in sent
    assert "@" not in sent
    assert pan not in sent
