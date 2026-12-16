"""Contract 1.2.0: semantic query and response-scan fields (additive)."""

from __future__ import annotations

from shared.contracts.cache import CacheResult
from shared.contracts.enums import CacheOutcome, Decision, Severity
from shared.contracts.gateway import GatewayResponse
from shared.contracts.guardrails import GuardrailResult, ResponseScanResult
from shared.contracts.openai_models import (
    ChatCompletionChoice,
    ChatCompletionResponse,
    ChatMessage,
)

EMAIL = "alice@example.com"  # synthetic canary
PLACEHOLDER = "[[FG:EMAIL:1:7f3a]]"


def _response(text: str) -> ChatCompletionResponse:
    message = ChatMessage(role="assistant", content=text)
    choice = ChatCompletionChoice(index=0, message=message, finish_reason="stop")
    return ChatCompletionResponse(id="r1", created=0, model="m", choices=[choice])


def _content(response: ChatCompletionResponse | None) -> object:
    assert response is not None
    return response.choices[0].message.content


def _guardrail_result(**extra: object) -> GuardrailResult:
    return GuardrailResult(
        request_id="req_1",
        decision=Decision.ALLOW,
        risk_score=0.0,
        risk_level=Severity.INFO,
        policy_name="p",
        policy_version="v",
        **extra,
    )


def _scan_result() -> ResponseScanResult:
    return ResponseScanResult(
        decision=Decision.ALLOW,
        scanned_response=_response(f"Contact {PLACEHOLDER}"),
        client_response=_response(f"Contact {EMAIL}"),
    )


def test_the_new_fields_default_to_none() -> None:
    assert _guardrail_result().sanitized_semantic_query is None
    scan = ResponseScanResult(decision=Decision.ALLOW)
    assert scan.scanned_response is None
    assert scan.client_response is None


def test_old_payloads_without_the_new_fields_still_validate() -> None:
    scan = ResponseScanResult.model_validate({"decision": "allow", "redaction_count": 0})
    assert scan.scanned_response is None
    result = GuardrailResult.model_validate(
        {
            "request_id": "req_1",
            "decision": "allow",
            "risk_score": 0.0,
            "risk_level": "info",
            "policy_name": "p",
            "policy_version": "v",
        }
    )
    assert result.sanitized_semantic_query is None


def test_the_sanitized_semantic_query_is_a_normal_serialized_field() -> None:
    query = f"price of {PLACEHOLDER} plan"
    result = _guardrail_result(sanitized_semantic_query=query)
    assert result.sanitized_semantic_query == query
    assert result.model_dump()["sanitized_semantic_query"] == query
    assert PLACEHOLDER in result.model_dump_json()


def test_the_response_fields_hold_full_responses() -> None:
    scan = _scan_result()
    assert _content(scan.scanned_response) == f"Contact {PLACEHOLDER}"
    assert _content(scan.client_response) == f"Contact {EMAIL}"


def test_the_response_fields_are_never_serialized() -> None:
    scan = _scan_result()
    dumped = scan.model_dump()
    assert "scanned_response" not in dumped
    assert "client_response" not in dumped
    as_json = scan.model_dump_json()
    assert EMAIL not in as_json
    assert PLACEHOLDER not in as_json


def test_the_response_fields_are_not_serialized_when_nested_in_a_gateway_response() -> None:
    gateway = GatewayResponse(
        request_id="req_1",
        tenant_id="t1",
        key_id="k1",
        served_from="provider",
        model_requested="m",
        cache=CacheResult(outcome=CacheOutcome.MISS),
        guardrail_out=_scan_result(),
    )
    as_json = gateway.model_dump_json()
    assert EMAIL not in as_json
    assert PLACEHOLDER not in as_json
    assert "client_response" not in as_json
