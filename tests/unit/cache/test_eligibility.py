from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from cache.eligibility import is_l2_eligible, store_ineligible_reasons
from shared.contracts.cache import CacheKeys, CacheStoreRequest
from shared.contracts.enums import (
    CacheBypassReason as B,
)
from shared.contracts.enums import ContentSource, Decision, FindingType, ProviderName, Severity
from shared.contracts.guardrails import Finding, ResponseScanResult
from shared.contracts.openai_models import ChatCompletionResponse, ChatMessage
from tests.unit.cache.l2_helpers import make_response
from tests.unit.cache.test_engine_l2 import make_inbound, make_request

LIMITS: dict[str, Any] = {"max_risk": 0.30, "max_response_bytes": 262_144}
FINDING = Finding(
    type=FindingType.SECRET_API_KEY,
    severity=Severity.HIGH,
    rule_id="SEC-TEST",
    confidence=0.9,
    source=ContentSource.RESPONSE,
)


def make_store(
    *,
    request_kw: dict[str, Any] | None = None,
    inbound_kw: dict[str, Any] | None = None,
    scan: ResponseScanResult | None = None,
    response: ChatCompletionResponse | None = None,
    **kw: Any,
) -> CacheStoreRequest:
    return CacheStoreRequest(
        tenant_id="t1",
        keys=CacheKeys(exact_key="x"),
        sanitized_request=make_request(**(request_kw or {})),
        response=response or make_response(),
        guardrail_inbound=make_inbound(**(inbound_kw or {})),
        response_scan=scan or ResponseScanResult(decision=Decision.ALLOW),
        provider=ProviderName.GROQ,
        model_served="m",
        **kw,
    )


def reasons(req: CacheStoreRequest, **limits: Any) -> list[B]:
    return store_ineligible_reasons(req, **{**LIMITS, **limits})


def finish(value: str | None) -> ChatCompletionResponse:
    response = make_response()
    response.choices[0].finish_reason = value
    return response


def with_tool_call() -> ChatCompletionResponse:
    response = make_response()
    response.choices[0].message = ChatMessage(
        role="assistant", content=None, tool_calls=[{"id": "1"}]
    )
    return response


def two_choices() -> ChatCompletionResponse:
    response = make_response()
    response.choices.append(response.choices[0].model_copy(update={"index": 1}))
    return response


def poisoned_response() -> ChatCompletionResponse:
    return make_response("hi\u200bthere")


def no_choices() -> ChatCompletionResponse:
    response = make_response()
    response.choices.clear()
    return response


def test_a_clean_complete_response_is_eligible() -> None:
    assert reasons(make_store()) == []


CASES: list[tuple[str, Callable[[], CacheStoreRequest], list[B]]] = [
    ("poisoned", lambda: make_store(response=poisoned_response()), [B.RESPONSE_NOT_CLEAN]),
    ("incomplete", lambda: make_store(completed=False), [B.INCOMPLETE_RESPONSE]),
    ("no-choices", lambda: make_store(response=no_choices()), [B.INCOMPLETE_RESPONSE]),
    ("redacted", lambda: make_store(inbound_kw={"redaction_count": 2}), [B.PII_OR_SECRET_PRESENT]),
    ("warn", lambda: make_store(inbound_kw={"decision": Decision.WARN}), [B.GUARDRAIL_NOT_CLEAN]),
    ("degraded", lambda: make_store(inbound_kw={"degraded": True}), [B.GUARDRAIL_NOT_CLEAN]),
    ("risky", lambda: make_store(inbound_kw={"risk_score": 0.31}), [B.RISK_ABOVE_THRESHOLD]),
    ("tools", lambda: make_store(request_kw={"tools": [{"type": "function"}]}), [B.TOOLS_PRESENT]),
    ("tool-call", lambda: make_store(response=with_tool_call()), [B.TOOLS_PRESENT]),
    ("n=2", lambda: make_store(request_kw={"n": 2}), [B.N_GREATER_THAN_ONE]),
    ("two-choices", lambda: make_store(response=two_choices()), [B.N_GREATER_THAN_ONE]),
    ("hot", lambda: make_store(request_kw={"temperature": 1.5}), [B.HIGH_TEMPERATURE]),
    (
        "scan-warn",
        lambda: make_store(scan=ResponseScanResult(decision=Decision.WARN)),
        [B.RESPONSE_NOT_CLEAN],
    ),
    (
        "scan-finding",
        lambda: make_store(scan=ResponseScanResult(decision=Decision.ALLOW, findings=[FINDING])),
        [B.RESPONSE_NOT_CLEAN],
    ),
    (
        "scan-redacted",
        lambda: make_store(scan=ResponseScanResult(decision=Decision.ALLOW, redaction_count=1)),
        [B.RESPONSE_NOT_CLEAN],
    ),
    ("length", lambda: make_store(response=finish("length")), [B.NON_STOP_FINISH]),
    ("no-finish", lambda: make_store(response=finish(None)), [B.NON_STOP_FINISH]),
]


@pytest.mark.parametrize(("name", "build", "expected"), CASES, ids=[c[0] for c in CASES])
def test_each_rule_fires_alone(
    name: str, build: Callable[[], CacheStoreRequest], expected: list[B]
) -> None:
    assert reasons(build()) == expected


def test_omitted_temperature_is_fine_for_l1_but_not_for_l2() -> None:
    req = make_store(request_kw={"temperature": None})
    assert reasons(req) == []
    assert reasons(req, max_temperature=0.5) == [B.HIGH_TEMPERATURE]


def test_response_size_limit() -> None:
    req = make_store()
    assert reasons(req, max_response_bytes=10) == [B.TOO_LARGE]
    assert reasons(req) == []


def test_multimodal_requests_are_ineligible() -> None:
    image = ChatMessage(
        role="user",
        content=[{"type": "text", "text": "hi"}, {"type": "image_url", "image_url": {"url": "x"}}],
    )
    assert reasons(make_store(request_kw={"messages": [image]})) == [B.MULTIMODAL]


def test_every_reason_is_reported_once_and_in_a_stable_order() -> None:
    req = make_store(
        request_kw={"n": 2, "temperature": 1.5},
        inbound_kw={"redaction_count": 1, "risk_score": 0.9},
        response=finish("length"),
        completed=False,
    )
    got = reasons(req)
    assert got == [
        B.INCOMPLETE_RESPONSE,
        B.PII_OR_SECRET_PRESENT,
        B.RISK_ABOVE_THRESHOLD,
        B.N_GREATER_THAN_ONE,
        B.HIGH_TEMPERATURE,
        B.NON_STOP_FINISH,
    ]
    assert len(got) == len(set(got))


@pytest.mark.parametrize(
    ("request_kw", "inbound_kw", "expected"),
    [
        ({"temperature": 0.2}, {}, True),
        ({"temperature": 0.5}, {}, True),
        ({"temperature": 0.9}, {}, False),
        ({"temperature": None}, {}, False),
        ({"temperature": 0.2}, {"redaction_count": 1}, False),
    ],
)
def test_l2_eligibility_follows_the_lookup_rules(
    request_kw: dict[str, Any], inbound_kw: dict[str, Any], expected: bool
) -> None:
    req = make_store(request_kw=request_kw, inbound_kw=inbound_kw)
    assert is_l2_eligible(req, max_temperature=0.5) is expected
