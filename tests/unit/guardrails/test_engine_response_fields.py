"""scan_response fills scanned_response and client_response (M1-8 step 6c)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any, NoReturn

import pytest

from guardrails import build_guardrail_engine
from guardrails import engine as engine_module
from guardrails.pii.redactor import placeholder_kind
from guardrails.pii.vault import PLACEHOLDER_RE, Vault
from shared.config import Settings
from shared.contracts.context import RequestContext, TenantContext
from shared.contracts.enums import Decision, FindingType, Severity
from shared.contracts.guardrails import GuardrailResult
from shared.contracts.openai_models import (
    ChatCompletionChoice,
    ChatCompletionResponse,
    ChatMessage,
)
from shared.contracts.protocols import GuardrailEngine

POLICIES_DIR = Path(__file__).resolve().parents[3] / "config" / "policies"
EMAIL = "alice@example.com"
KEY = "gsk_" + "Zq4Mw7Hx" * 3


def _engine(tmp_path: Path, response_scan: str = "redact") -> GuardrailEngine:
    text = (POLICIES_DIR / "default.yaml").read_text(encoding="utf-8")
    assert "response_scan: redact" in text
    (tmp_path / "default.yaml").write_text(
        text.replace("response_scan: redact", f"response_scan: {response_scan}", 1),
        encoding="utf-8",
    )
    shutil.copy(POLICIES_DIR / "strict.yaml", tmp_path / "strict.yaml")
    return build_guardrail_engine(Settings(_env_file=None, policies_dir=tmp_path))


def _ctx() -> RequestContext:
    tenant = TenantContext(tenant_id="t1", key_id="k1", key_prefix="fgx-test0001")
    return RequestContext(
        request_id="req_TEST001", tenant=tenant, received_at_unix_ms=1_700_000_000_000
    )


def _inbound(vault: object = None) -> GuardrailResult:
    return GuardrailResult(
        request_id="req_TEST001",
        decision=Decision.ALLOW,
        risk_score=0.0,
        risk_level=Severity.INFO,
        policy_name="default",
        policy_version="v",
        vault=vault,
    )


def _message(content: object = None, **extra: object) -> ChatMessage:
    return ChatMessage.model_validate({"role": "assistant", "content": content, **extra})


def _response(*messages: ChatMessage) -> ChatCompletionResponse:
    choices = [
        ChatCompletionChoice(index=i, message=m, finish_reason="stop")
        for i, m in enumerate(messages)
    ]
    return ChatCompletionResponse(id="r1", created=0, model="m", choices=choices)


def _content(response: ChatCompletionResponse | None, choice: int = 0) -> object:
    assert response is not None
    return response.choices[choice].message.content


async def _scan(engine: GuardrailEngine, response: ChatCompletionResponse, vault: object = None):  # type: ignore[no-untyped-def]
    return await engine.scan_response(_ctx(), response, _inbound(vault))


async def test_a_clean_answer_comes_back_in_every_field(tmp_path: Path) -> None:
    response = _response(_message("All good."))
    result = await _scan(_engine(tmp_path), response)
    assert result.decision is Decision.ALLOW
    assert result.scanned_response == response
    assert result.client_response == response
    assert result.sanitized_text == "All good."


async def test_a_new_email_is_hidden_in_both_versions(tmp_path: Path) -> None:
    result = await _scan(_engine(tmp_path), _response(_message(f"Write to {EMAIL} today.")))
    assert EMAIL not in str(_content(result.scanned_response))
    assert _content(result.client_response) == _content(result.scanned_response)
    assert result.sanitized_text == _content(result.scanned_response)
    assert result.redaction_count == 1


async def test_an_echoed_placeholder_is_restored_only_in_the_client_version(
    tmp_path: Path,
) -> None:
    vault = Vault()
    placeholder = vault.placeholder_for(
        placeholder_kind(FindingType.PII_EMAIL), EMAIL, restorable=True
    )
    result = await _scan(
        _engine(tmp_path), _response(_message(f"Contact {placeholder} today.")), vault
    )
    assert _content(result.scanned_response) == f"Contact {placeholder} today."
    assert _content(result.client_response) == f"Contact {EMAIL} today."
    assert result.sanitized_text == f"Contact {placeholder} today."
    assert EMAIL not in json.dumps(result.scanned_response.model_dump())
    assert PLACEHOLDER_RE.search(str(_content(result.scanned_response)))


async def test_every_choice_is_returned_not_just_the_first(tmp_path: Path) -> None:
    response = _response(_message("first"), _message(f"Mail {EMAIL}"), _message(f"Key {KEY}"))
    result = await _scan(_engine(tmp_path), response)
    for version in (result.scanned_response, result.client_response):
        assert version is not None
        assert len(version.choices) == 3
        assert _content(version, 0) == "first"
        assert EMAIL not in str(_content(version, 1))
        assert KEY not in str(_content(version, 2))
    assert result.sanitized_text == "first"
    assert result.redaction_count == 2


async def test_tool_call_arguments_are_in_both_versions_and_hidden(tmp_path: Path) -> None:
    call = {
        "id": "call_1",
        "type": "function",
        "function": {"name": "send", "arguments": json.dumps({"to": EMAIL})},
    }
    result = await _scan(_engine(tmp_path), _response(_message(None, tool_calls=[call])))
    for version in (result.scanned_response, result.client_response):
        assert version is not None
        calls = version.choices[0].message.tool_calls
        assert calls is not None
        assert calls[0]["id"] == "call_1"
        assert EMAIL not in json.dumps(calls)
    assert result.sanitized_text is None  # no text content: the interim field has nothing


async def test_the_response_bodies_are_never_serialized(tmp_path: Path) -> None:
    result = await _scan(_engine(tmp_path), _response(_message(f"Mail {EMAIL} and key {KEY}")))
    assert result.scanned_response is not None
    dumped = result.model_dump_json()
    assert "scanned_response" not in dumped
    assert "client_response" not in dumped
    assert EMAIL not in dumped
    assert KEY not in dumped


async def test_a_warn_policy_leaves_values_visible_in_both_versions(tmp_path: Path) -> None:
    text = f"Mail {EMAIL}"
    result = await _scan(_engine(tmp_path, "warn"), _response(_message(text)))
    assert result.decision is Decision.WARN
    assert _content(result.scanned_response) == text
    assert _content(result.client_response) == text
    assert result.redaction_count == 0


async def test_a_block_policy_returns_no_body_at_all(tmp_path: Path) -> None:
    result = await _scan(_engine(tmp_path, "block"), _response(_message(f"Mail {EMAIL}")))
    assert result.decision is Decision.BLOCK
    assert result.scanned_response is None
    assert result.client_response is None
    assert result.sanitized_text is None
    assert result.findings


async def test_a_missing_vault_is_handled(tmp_path: Path) -> None:
    result = await _scan(_engine(tmp_path), _response(_message(f"Mail {EMAIL}")), None)
    assert EMAIL not in str(_content(result.client_response))
    assert result.redaction_count == 1


async def test_a_failing_scan_returns_no_body(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def boom(*args: Any, **kwargs: Any) -> NoReturn:
        raise RuntimeError(f"boom {EMAIL}")

    monkeypatch.setattr(engine_module, "scan_response_body", boom)
    result = await _scan(_engine(tmp_path), _response(_message(f"Mail {EMAIL}")))
    assert result.decision is Decision.BLOCK
    assert result.scanned_response is None
    assert result.client_response is None
    assert EMAIL not in result.model_dump_json()


async def test_the_callers_response_is_not_modified(tmp_path: Path) -> None:
    response = _response(_message(f"Mail {EMAIL} and key {KEY}"))
    before = response.model_copy(deep=True)
    await _scan(_engine(tmp_path), response)
    assert response == before
