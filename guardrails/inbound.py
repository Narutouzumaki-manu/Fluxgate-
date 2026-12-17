"""Inbound analysis: scan, sanitize, decide (M1-8 step 4a).

Synchronous and deterministic. Timeouts, offloading and error policy are added by the
engine wrapper (step 4b). Risk is an assessment, not a guarantee.
"""

from __future__ import annotations

import asyncio
import time
from collections import Counter
from collections.abc import Iterator
from dataclasses import replace

from guardrails.decision import DecisionResult, decide
from guardrails.injection.context_scanner import ContextItem, scan_context
from guardrails.injection.report import findings_from_hits
from guardrails.injection.scanner import ScanTarget, scan
from guardrails.injection.scorer import risk_level
from guardrails.oversize import is_oversize, oversize_finding, scan_budget, shrink_to_budget
from guardrails.pii.vault import Vault
from guardrails.sanitize import sanitize_extra_text, sanitize_request, source_for_role
from shared.contracts.enums import ContentSource, Decision, GuardrailStage, Severity
from shared.contracts.guardrails import Finding, GuardrailPolicy, GuardrailResult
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


_RANK = {Decision.ALLOW: 0, Decision.WARN: 1, Decision.BLOCK: 2}


def _shrink_inputs(
    targets: list[ScanTarget], items: list[ContextItem], budget: int
) -> tuple[list[ScanTarget], list[ContextItem], bool]:
    """Cut the texts the injection scan reads to `budget`. The last value says if any was cut."""
    texts = [t.text for t in targets] + [i.text for i in items]
    cut = shrink_to_budget(texts, budget)
    n = len(targets)
    new_targets = [replace(t, text=s) for t, s in zip(targets, cut[:n], strict=True)]
    new_items = [replace(i, text=s) for i, s in zip(items, cut[n:], strict=True)]
    return new_targets, new_items, cut != texts


def _without_span(finding: Finding) -> Finding:
    """Spans of a cut text point into the shrunk text, so they are dropped."""
    return finding.model_copy(update={"span": None, "meta": {**finding.meta, "truncated": "1"}})


def _with_oversize(
    base: DecisionResult, effective: Decision, total: int, policy: GuardrailPolicy
) -> DecisionResult:
    """The oversize outcome applies only when it is stricter than the normal decision."""
    if _RANK[effective] <= _RANK[base.decision]:
        return base
    limit = policy.max_inspect_chars
    if effective is Decision.BLOCK:
        reason = (
            f"request has {total} characters, over the {limit} limit; "
            f"policy {policy.name} blocks oversize requests"
        )
    else:
        reason = (
            f"request has {total} characters, over the {limit} limit of policy {policy.name}; "
            "injection scan covered only part of it"
        )
    return DecisionResult(effective, reason)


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

    # Oversize: the injection scan reads a shrunk view; redaction below still sees everything.
    total = request_chars(request)
    oversize = is_oversize(total, policy)
    truncated = False
    if oversize:
        targets, items, truncated = _shrink_inputs(targets, items, scan_budget(policy))

    direct = scan(targets)
    untrusted = scan_context(items)
    risk = min(1.0, max(0.0, 1.0 - (1.0 - direct.risk) * (1.0 - untrusted.risk)))

    vault = Vault()
    sanitized = sanitize_request(request, policy, vault)

    query = options.semantic_query if options is not None else None
    extra = sanitize_extra_text(query, policy, vault, location="semantic_query") if query else None

    injection = [
        *findings_from_hits(direct.hits, policy),
        *findings_from_hits(untrusted.hits, policy),
    ]
    if truncated:
        injection = [_without_span(f) for f in injection]

    findings = [*sanitized.findings, *(extra.findings if extra else ()), *injection]
    counts = Counter(sanitized.counts)
    if extra is not None:
        counts.update(extra.counts)

    outcome = decide(risk, findings, policy)
    if oversize:
        # A partial scan must never look cache-clean, so on_oversize=allow counts as warn.
        effective = Decision.BLOCK if policy.on_oversize is Decision.BLOCK else Decision.WARN
        findings.append(
            oversize_finding(total, policy.model_copy(update={"on_oversize": effective}))
        )
        outcome = _with_oversize(outcome, effective, total, policy)

    return GuardrailResult(
        request_id=request_id,
        stage=GuardrailStage.INBOUND,
        decision=outcome.decision,
        risk_score=risk,
        risk_level=risk_level(risk),
        findings=findings,
        sanitized_request=None if outcome.decision is Decision.BLOCK else sanitized.request,
        redaction_count=sanitized.redaction_count + (extra.redaction_count if extra else 0),
        redacted_types=dict(counts),
        sanitized_semantic_query=(
            None if extra is None or outcome.decision is Decision.BLOCK else extra.text
        ),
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
