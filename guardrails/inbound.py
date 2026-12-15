"""Inbound analysis: scan, sanitize, decide (M1-8 step 4a).

Synchronous and deterministic. Timeouts, offloading and error policy are added by the
engine wrapper (step 4b). Risk is an assessment, not a guarantee.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterator

from guardrails.decision import decide
from guardrails.injection.context_scanner import ContextItem, scan_context
from guardrails.injection.report import findings_from_hits
from guardrails.injection.scanner import ScanTarget, scan
from guardrails.injection.scorer import risk_level
from guardrails.pii.vault import Vault
from guardrails.sanitize import sanitize_request, source_for_role
from shared.contracts.enums import ContentSource, Decision, GuardrailStage, Severity
from shared.contracts.guardrails import GuardrailPolicy, GuardrailResult
from shared.contracts.openai_models import ChatCompletionRequest, ChatMessage

_OPERATOR_ROLES = frozenset({"system", "developer"})


def _texts(message: ChatMessage) -> Iterator[str]:
    content = message.content
    if isinstance(content, str):
        yield content
    elif isinstance(content, list):
        for part in content:
            text = part.get("text")
            if isinstance(text, str):
                yield text


def analyze_inbound(
    request: ChatCompletionRequest, policy: GuardrailPolicy, request_id: str
) -> GuardrailResult:
    start = time.perf_counter()
    targets: list[ScanTarget] = []
    items: list[ContextItem] = []
    for index, message in enumerate(request.messages):
        if message.role in _OPERATOR_ROLES and not policy.inspect_system_messages:
            continue
        source = source_for_role(message.role)
        for text in _texts(message):
            if source is ContentSource.TOOL:
                items.append(ContextItem(text, source, message_index=index))
            else:
                targets.append(ScanTarget(text, source, message_index=index))
    options = request.fluxgate
    if options is not None and options.retrieved_context and policy.inspect_retrieved_context:
        for chunk in options.retrieved_context:
            items.append(ContextItem(chunk.text, ContentSource.RETRIEVED_CONTEXT, chunk.chunk_id))

    direct = scan(targets)
    untrusted = scan_context(items)
    risk = min(1.0, max(0.0, 1.0 - (1.0 - direct.risk) * (1.0 - untrusted.risk)))

    vault = Vault()
    sanitized = sanitize_request(request, policy, vault)
    findings = [
        *sanitized.findings,
        *findings_from_hits(direct.hits, policy),
        *findings_from_hits(untrusted.hits, policy),
    ]
    outcome = decide(risk, findings, policy)
    return GuardrailResult(
        request_id=request_id,
        stage=GuardrailStage.INBOUND,
        decision=outcome.decision,
        risk_score=risk,
        risk_level=risk_level(risk),
        findings=findings,
        sanitized_request=None if outcome.decision is Decision.BLOCK else sanitized.request,
        redaction_count=sanitized.redaction_count,
        redacted_types=sanitized.counts,
        policy_name=policy.name,
        policy_version=policy.version,
        reason=outcome.reason,
        latency_ms=(time.perf_counter() - start) * 1000,
        vault=vault,
    )


def _message_chars(message: ChatMessage) -> int:
    total = sum(len(text) for text in _texts(message))
    for call in message.tool_calls or []:
        for key, field in (("function", "arguments"), ("custom", "input")):
            inner = call.get(key)
            if isinstance(inner, dict) and isinstance(inner.get(field), str):
                total += len(inner[field])
    return total


def request_chars(request: ChatCompletionRequest) -> int:
    """Characters the engine must scan: message text, tool-call arguments, retrieved chunks."""
    total = sum(_message_chars(message) for message in request.messages)
    options = request.fluxgate
    if options is not None and options.retrieved_context:
        total += sum(len(chunk.text) for chunk in options.retrieved_context)
    return total


def _degraded(
    request: ChatCompletionRequest,
    policy: GuardrailPolicy,
    request_id: str,
    cause: str,
    started: float,
) -> GuardrailResult:
    """Result for a failed or timed-out analysis, following policy.on_internal_error.

    The reason names the cause only, never the exception text (it could hold request text).
    """
    decision = policy.on_internal_error
    blocked = decision is Decision.BLOCK
    action = "request blocked" if blocked else "request forwarded without inspection"
    return GuardrailResult(
        request_id=request_id,
        stage=GuardrailStage.INBOUND,
        decision=decision,
        risk_score=0.0,
        risk_level=Severity.INFO,
        sanitized_request=None
        if blocked
        else request.model_copy(update={"fluxgate": None}, deep=True),
        policy_name=policy.name,
        policy_version=policy.version,
        degraded=True,
        reason=f"guardrails unavailable ({cause}); {action}",
        latency_ms=(time.perf_counter() - started) * 1000,
    )


async def run_inbound(
    request: ChatCompletionRequest,
    policy: GuardrailPolicy,
    request_id: str,
    *,
    timeout_ms: int,
    offload_chars: int,
) -> GuardrailResult:
    """analyze_inbound with offloading, a deadline and the on_internal_error policy.

    Limits: a worker thread cannot be killed (a timed-out scan keeps running and its
    result is discarded), and a scan that runs inline cannot be interrupted.
    """
    started = time.perf_counter()
    try:
        if request_chars(request) > offload_chars:
            return await asyncio.wait_for(
                asyncio.to_thread(analyze_inbound, request, policy, request_id),
                timeout=timeout_ms / 1000,
            )
        return analyze_inbound(request, policy, request_id)
    except TimeoutError:
        return _degraded(request, policy, request_id, "timeout", started)
    except Exception:
        return _degraded(request, policy, request_id, "internal error", started)
