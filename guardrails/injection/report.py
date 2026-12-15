"""Turn injection rule hits into contract Findings (M1-8 step 3a).

A finding never carries the matched text: only the rule id, the span and flags.
Spans point into the original text. Risk is an assessment, not a guarantee.
"""

from __future__ import annotations

from collections.abc import Iterable

from guardrails.actions import action_for
from guardrails.injection.rules import RULES_BY_ID
from guardrails.injection.scorer import RuleHit, risk_level
from shared.contracts.guardrails import Finding, GuardrailPolicy


def findings_from_hits(hits: Iterable[RuleHit], policy: GuardrailPolicy) -> list[Finding]:
    findings: list[Finding] = []
    for hit in hits:
        rule = RULES_BY_ID[hit.rule_id]
        meta = {"category": rule.category.value}
        if hit.decoded:
            meta["decoded"] = "1"
        if hit.obfuscated:
            meta["obfuscated"] = "1"
        if hit.ctx_factor != 1.0:
            meta["ctx_factor"] = f"{hit.ctx_factor:.2f}"
        findings.append(
            Finding(
                type=rule.finding_type,
                severity=risk_level(hit.probability),
                rule_id=hit.rule_id,
                confidence=hit.probability,
                source=hit.source,
                message_index=hit.message_index,
                chunk_id=hit.chunk_id,
                span=(hit.start, hit.end),
                masked_preview=None,
                action=action_for(policy, rule.finding_type),
                meta=meta,
            )
        )
    return findings
