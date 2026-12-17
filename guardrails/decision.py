"""Final ALLOW / WARN / BLOCK decision for a request (TRD A2.2).

Pure function. The reason is human-safe: it names finding types and thresholds,
never matched text. Risk is an assessment, not a guarantee.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from shared.contracts.enums import Decision, RedactionAction
from shared.contracts.guardrails import Finding, GuardrailPolicy


@dataclass(frozen=True, slots=True)
class DecisionResult:
    decision: Decision
    reason: str | None


def _types(findings: tuple[Finding, ...], action: RedactionAction) -> str:
    return ", ".join(sorted({f.type.value for f in findings if f.action is action}))


def decide(risk: float, findings: Iterable[Finding], policy: GuardrailPolicy) -> DecisionResult:
    if not 0.0 <= risk <= 1.0:
        raise ValueError("risk must be between 0 and 1")
    items = tuple(findings)
    blocked = _types(items, RedactionAction.BLOCK)
    if blocked:
        return DecisionResult(Decision.BLOCK, f"policy {policy.name} blocks: {blocked}")
    if risk >= policy.injection_block_threshold:
        return DecisionResult(
            Decision.BLOCK,
            f"injection risk {risk:.2f} reached the block threshold "
            f"{policy.injection_block_threshold:.2f} of policy {policy.name}",
        )
    if risk >= policy.injection_warn_threshold:
        return DecisionResult(
            Decision.WARN,
            f"injection risk {risk:.2f} reached the warn threshold "
            f"{policy.injection_warn_threshold:.2f} of policy {policy.name}",
        )
    warned = _types(items, RedactionAction.WARN)
    if warned:
        return DecisionResult(Decision.WARN, f"policy {policy.name} warns about: {warned}")
    return DecisionResult(Decision.ALLOW, None)
