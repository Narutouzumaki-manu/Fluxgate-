"""Tests for action_for_detection and finding_from_detection(action=) (M1-8 step 3b-1)."""

from __future__ import annotations

from pathlib import Path

import pytest

from guardrails.actions import SENSITIVE_TYPES, action_for_detection, hides_value
from guardrails.detection import Detection
from guardrails.findings import finding_from_detection
from guardrails.pii.vault import Vault
from guardrails.policy import load_policy
from guardrails.sanitize import _Run
from shared.contracts.enums import FindingType, RedactionAction
from shared.contracts.guardrails import GuardrailPolicy, TypePolicy

A = RedactionAction
POLICIES_DIR = Path(__file__).resolve().parents[3] / "config" / "policies"
DEFAULT = load_policy("default", POLICIES_DIR)
STRICT = load_policy("strict", POLICIES_DIR)
EMPTY = GuardrailPolicy(name="empty", version="v0")
MILD = GuardrailPolicy(
    name="mild",
    version="v1",
    pii={
        FindingType.PII_EMAIL: TypePolicy(action=A.WARN),
        FindingType.PII_PHONE: TypePolicy(action=A.ALLOW),
        FindingType.CUSTOM: TypePolicy(action=A.ALLOW),
    },
    secrets=TypePolicy(action=A.WARN),
)
POLICIES = [DEFAULT, STRICT, EMPTY, MILD]


def _detection(finding_type: FindingType, *, never_restore: bool = False) -> Detection:
    return Detection(
        type=finding_type,
        rule_id="TEST-1",
        start=0,
        end=5,
        confidence=0.9,
        never_restore=never_restore,
    )


@pytest.mark.parametrize(
    ("policy", "finding_type", "never_restore", "expected"),
    [
        (DEFAULT, FindingType.PII_EMAIL, False, A.REDACT),
        (DEFAULT, FindingType.PII_EMAIL, True, A.REDACT),
        (STRICT, FindingType.PII_CARD, False, A.BLOCK),
        (STRICT, FindingType.PII_EMAIL, False, A.REDACT),
        (STRICT, FindingType.PII_EMAIL, True, A.BLOCK),  # a secret merged into an email span
        (MILD, FindingType.PII_EMAIL, False, A.WARN),
        (MILD, FindingType.PII_PHONE, False, A.ALLOW),
        (MILD, FindingType.PII_PHONE, True, A.WARN),  # secrets=WARN raises ALLOW to WARN
        (MILD, FindingType.CUSTOM, False, A.REDACT),  # forged placeholders are never left visible
        (MILD, FindingType.SECRET_API_KEY, False, A.WARN),
    ],
)
def test_action_for_detection_table(
    policy: GuardrailPolicy,
    finding_type: FindingType,
    never_restore: bool,
    expected: RedactionAction,
) -> None:
    detection = _detection(finding_type, never_restore=never_restore)
    assert action_for_detection(policy, detection) is expected


@pytest.mark.parametrize("policy", POLICIES, ids=lambda p: p.name)
@pytest.mark.parametrize("finding_type", sorted(SENSITIVE_TYPES))
@pytest.mark.parametrize("never_restore", [False, True])
def test_action_agrees_with_the_real_sanitizer_decision(
    policy: GuardrailPolicy, finding_type: FindingType, never_restore: bool
) -> None:
    # Reaches into a private method on purpose: this must never drift from the sanitizer.
    detection = _detection(finding_type, never_restore=never_restore)
    action = action_for_detection(policy, detection)
    assert hides_value(action) is _Run(policy, Vault())._should_redact(detection)


def test_finding_default_action_is_still_redact() -> None:
    finding = finding_from_detection(_detection(FindingType.PII_EMAIL), "alice@example.com")
    assert finding.action is A.REDACT


@pytest.mark.parametrize("action", list(RedactionAction))
def test_finding_carries_the_given_action_and_keeps_the_mask(action: RedactionAction) -> None:
    finding = finding_from_detection(
        _detection(FindingType.PII_EMAIL), "alice@example.com", action=action
    )
    assert finding.action is action
    assert finding.masked_preview == "a***@e*****.com"
    assert "alice" not in finding.model_dump_json()


def test_a_block_finding_makes_decide_block() -> None:
    from guardrails.decision import decide
    from shared.contracts.enums import Decision

    detection = _detection(FindingType.PII_AADHAAR)
    finding = finding_from_detection(
        detection, "234567890124", action=action_for_detection(STRICT, detection)
    )
    assert finding.action is A.BLOCK
    assert decide(0.0, [finding], STRICT).decision is Decision.BLOCK
