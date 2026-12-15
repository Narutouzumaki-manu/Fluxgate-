"""Inbound analysis: scan, sanitize, decide (M1-8 step 4a).

Synchronous and deterministic. Timeouts, offloading and error policy are added by the
engine wrapper (step 4b). Risk is an assessment, not a guarantee.
"""

from __future__ import annotations

import time
from collections.abc import Iterator

from guardrails.decision import decide
from guardrails.injection.context_scanner import ContextItem, scan_context
from guardrails.injection.report import findings_from_hits
from guardrails.injection.scanner import ScanTarget, scan
from guardrails.injection.scorer import risk_level
from guardrails.pii.vault import Vault
from guardrails.sanitize import sanitize_request, source_for_role
from shared.contracts.enums import ContentSource, Decision, GuardrailStage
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
