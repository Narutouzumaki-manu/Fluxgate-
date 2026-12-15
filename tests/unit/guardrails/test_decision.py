"""Tests for decide() (M1-8 step 1)."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from guardrails.decision import decide
from shared.contracts.enums import (
    ContentSource,
    Decision,
    FindingType,
    RedactionAction,
    Severity,
)
from shared.contracts.guardrails import Finding, GuardrailPolicy

A = RedactionAction
RANK = {Decision.ALLOW: 0, Decision.WARN: 1, Decision.BLOCK: 2}
DEFAULT = GuardrailPolicy(name="default", version="v1")
STRICT = GuardrailPolicy(
    name="strict",
    version="v2",
    injection_warn_threshold=0.35,
    injection_block_threshold=0.70,
)


def _finding(action: RedactionAction, type_: FindingType = FindingType.PII_EMAIL) -> Finding:
    return Finding(
        type=type_,
        severity=Severity.LOW,
        rule_id="TEST-1",
        confidence=0.9,
        source=ContentSource.USER,
        action=action,
    )


@pytest.mark.parametrize(
    ("risk", "actions", "expected"),
    [
        (0.0, [], Decision.ALLOW),
        (0.4999, [], Decision.ALLOW),
        (0.50, [], Decision.WARN),
        (0.8499, [], Decision.WARN),
        (0.85, [], Decision.BLOCK),
        (1.0, [], Decision.BLOCK),
        (0.1, [A.REDACT], Decision.ALLOW),
        (0.1, [A.ALLOW], Decision.ALLOW),
        (0.1, [A.WARN], Decision.WARN),
        (0.1, [A.BLOCK], Decision.BLOCK),
        (0.6, [A.WARN], Decision.WARN),
        (0.9, [A.WARN], Decision.BLOCK),
        (0.0, [A.REDACT, A.WARN, A.BLOCK], Decision.BLOCK),
    ],
)
def test_default_policy_table(
    risk: float, actions: list[RedactionAction], expected: Decision
) -> None:
    assert decide(risk, [_finding(a) for a in actions], DEFAULT).decision is expected


@pytest.mark.parametrize(
    ("risk", "expected"),
    [(0.34, Decision.ALLOW), (0.35, Decision.WARN), (0.69, Decision.WARN), (0.70, Decision.BLOCK)],
)
def test_strict_policy_uses_its_own_thresholds(risk: float, expected: Decision) -> None:
    assert decide(risk, [], STRICT).decision is expected


def test_allow_has_no_reason() -> None:
    assert decide(0.1, [], DEFAULT).reason is None


def test_block_by_finding_names_the_types_once_and_sorted() -> None:
    findings = [
        _finding(A.BLOCK, FindingType.PII_CARD),
        _finding(A.BLOCK, FindingType.PII_AADHAAR),
        _finding(A.BLOCK, FindingType.PII_CARD),
        _finding(A.WARN, FindingType.PII_EMAIL),
    ]
    reason = decide(0.0, findings, DEFAULT).reason
    assert reason == "policy default blocks: pii_aadhaar, pii_card"


def test_block_by_risk_names_risk_and_threshold() -> None:
    reason = decide(0.9, [], DEFAULT).reason
    assert reason is not None
    assert "0.90" in reason
    assert "0.85" in reason


def test_warn_by_risk_names_risk_and_threshold() -> None:
    reason = decide(0.6, [], DEFAULT).reason
    assert reason is not None
    assert "0.60" in reason
    assert "0.50" in reason


def test_warn_by_finding_names_the_type() -> None:
    reason = decide(0.1, [_finding(A.WARN, FindingType.PII_PHONE)], DEFAULT).reason
    assert reason == "policy default warns about: pii_phone"


@pytest.mark.parametrize("risk", [-0.1, 1.1, float("nan")])
def test_risk_outside_zero_one_is_rejected(risk: float) -> None:
    with pytest.raises(ValueError, match="risk"):
        decide(risk, [], DEFAULT)


risks = st.floats(min_value=0.0, max_value=1.0, allow_nan=False)
action_lists = st.lists(st.sampled_from(list(RedactionAction)), max_size=6)


@given(risks, action_lists.flatmap(lambda xs: st.tuples(st.just(xs), st.permutations(xs))))
def test_finding_order_does_not_change_the_decision(
    risk: float, pair: tuple[list[RedactionAction], list[RedactionAction]]
) -> None:
    first, second = pair
    a = decide(risk, [_finding(x) for x in first], DEFAULT)
    b = decide(risk, [_finding(x) for x in second], DEFAULT)
    assert a == b


@given(risks, risks, action_lists)
def test_higher_risk_never_gives_a_milder_decision(
    r1: float, r2: float, actions: list[RedactionAction]
) -> None:
    low, high = sorted((r1, r2))
    findings = [_finding(x) for x in actions]
    assert (
        RANK[decide(low, findings, DEFAULT).decision]
        <= RANK[decide(high, findings, DEFAULT).decision]
    )


@given(risks, action_lists)
def test_a_block_action_always_blocks(risk: float, actions: list[RedactionAction]) -> None:
    findings = [_finding(x) for x in [*actions, A.BLOCK]]
    assert decide(risk, findings, DEFAULT).decision is Decision.BLOCK
