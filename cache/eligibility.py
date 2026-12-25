"""Which responses may be stored (TRD A7.5). Pure: every limit is passed in."""

from __future__ import annotations

import orjson

from cache.l2_semantic import _has_tools, _is_multimodal, l2_bypass_reason
from cache.poisoning import response_is_poisoned
from shared.contracts.cache import CacheStoreRequest
from shared.contracts.enums import CacheBypassReason, Decision

B = CacheBypassReason


def store_ineligible_reasons(
    req: CacheStoreRequest,
    *,
    max_risk: float,
    max_response_bytes: int,
    max_temperature: float = 1.0,
) -> list[CacheBypassReason]:
    """Every reason this response must not be stored; an empty list means it may be."""
    reasons: list[CacheBypassReason] = []

    add = reasons.append

    inbound, request, response = req.guardrail_inbound, req.sanitized_request, req.response
    choices = response.choices
    if not req.completed or not choices:
        add(B.INCOMPLETE_RESPONSE)
    if inbound.redaction_count > 0:
        add(B.PII_OR_SECRET_PRESENT)
    elif not inbound.cache_clean:
        add(B.GUARDRAIL_NOT_CLEAN)
    if inbound.risk_score > max_risk:
        add(B.RISK_ABOVE_THRESHOLD)
    if _has_tools(request) or any(c.message.tool_calls for c in choices):
        add(B.TOOLS_PRESENT)
    if _is_multimodal(request):
        add(B.MULTIMODAL)
    if (request.n or 1) > 1 or len(choices) > 1:
        add(B.N_GREATER_THAN_ONE)
    temperature = 1.0 if request.temperature is None else request.temperature
    if temperature > max_temperature:
        add(B.HIGH_TEMPERATURE)
    scan = req.response_scan
    if (
        scan.decision != Decision.ALLOW
        or scan.findings
        or scan.redaction_count > 0
        or response_is_poisoned(response)
    ):
        add(B.RESPONSE_NOT_CLEAN)
    if any(c.finish_reason != "stop" for c in choices):
        add(B.NON_STOP_FINISH)
    if len(orjson.dumps(response.model_dump(mode="json"))) > max_response_bytes:
        add(B.TOO_LARGE)
    return reasons


def is_l2_eligible(req: CacheStoreRequest, *, max_temperature: float) -> bool:
    """May this entry also be served by the semantic cache? (stored in l2_eligible)"""
    return (
        l2_bypass_reason(
            req.sanitized_request, req.guardrail_inbound, max_temperature=max_temperature
        )
        is None
    )
