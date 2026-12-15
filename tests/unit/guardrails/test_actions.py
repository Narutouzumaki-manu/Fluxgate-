"""Tests for action_for and hides_value (M1-8 step 2)."""

from __future__ import annotations

from pathlib import Path

import pytest

from guardrails import actions
from guardrails.actions import (
    DETECTION_ONLY_TYPES,
    SENSITIVE_TYPES,
    action_for,
    hides_value,
)
from guardrails.pii.vault import Vault
from guardrails.policy import load_policy
from guardrails.sanitize import sanitize_request
from shared.contracts.enums import FindingType, RedactionAction
from shared.contracts.guardrails import GuardrailPolicy, TypePolicy
from shared.contracts.openai_models import ChatCompletionRequest, ChatMessage

A = RedactionAction
POLICIES_DIR = Path(__file__).resolve().parents[3] / "config" / "policies"
DEFAULT = load_policy("default", POLICIES_DIR)
STRICT = load_policy("strict", POLICIES_DIR)
EMPTY = GuardrailPolicy(name="empty", version="v0")


def test_every_finding_type_is_classified_exactly_once() -> None:
    assert SENSITIVE_TYPES.isdisjoint(DETECTION_ONLY_TYPES)
    assert set(FindingType) == SENSITIVE_TYPES | DETECTION_ONLY_TYPES


def test_an_unclassified_type_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        actions,
        "DETECTION_ONLY_TYPES",
        DETECTION_ONLY_TYPES - {FindingType.JAILBREAK},
    )
    with pytest.raises(ValueError, match="unclassified"):
        action_for(DEFAULT, FindingType.JAILBREAK)


@pytest.mark.parametrize("policy", [DEFAULT, STRICT, EMPTY], ids=lambda p: p.name)
@pytest.mark.parametrize("finding_type", sorted(DETECTION_ONLY_TYPES))
def test_detection_only_types_are_always_allow(
    policy: GuardrailPolicy, finding_type: FindingType
) -> None:
    assert action_for(policy, finding_type) is A.ALLOW


@pytest.mark.parametrize(
    ("finding_type", "expected"),
    [
        (FindingType.PII_EMAIL, A.REDACT),
        (FindingType.PII_PHONE, A.REDACT),
        (FindingType.PII_AADHAAR, A.REDACT),
        (FindingType.PII_PAN, A.REDACT),
        (FindingType.PII_CARD, A.REDACT),
        (FindingType.SECRET_API_KEY, A.REDACT),
        (FindingType.SECRET_TOKEN, A.REDACT),
        (FindingType.SECRET_PRIVATE_KEY, A.REDACT),
        (FindingType.SECRET_HIGH_ENTROPY, A.REDACT),
        (FindingType.CUSTOM, A.REDACT),
    ],
)
def test_default_policy_redacts_everything_sensitive(
    finding_type: FindingType, expected: RedactionAction
) -> None:
    assert action_for(DEFAULT, finding_type) is expected


@pytest.mark.parametrize(
    ("finding_type", "expected"),
    [
        (FindingType.PII_EMAIL, A.REDACT),
        (FindingType.PII_PHONE, A.REDACT),
        (FindingType.PII_AADHAAR, A.BLOCK),
        (FindingType.PII_PAN, A.BLOCK),
        (FindingType.PII_CARD, A.BLOCK),
        (FindingType.SECRET_API_KEY, A.BLOCK),
        (FindingType.SECRET_TOKEN, A.BLOCK),
        (FindingType.SECRET_PRIVATE_KEY, A.BLOCK),
        (FindingType.SECRET_HIGH_ENTROPY, A.BLOCK),
        (FindingType.CUSTOM, A.REDACT),
    ],
)
def test_strict_policy_blocks_the_high_risk_types(
    finding_type: FindingType, expected: RedactionAction
) -> None:
    assert action_for(STRICT, finding_type) is expected


@pytest.mark.parametrize("finding_type", sorted(SENSITIVE_TYPES))
def test_a_type_missing_from_the_policy_is_redacted(finding_type: FindingType) -> None:
    assert action_for(EMPTY, finding_type) is A.REDACT


@pytest.mark.parametrize(
    ("action", "hides"),
    [(A.REDACT, True), (A.BLOCK, True), (A.WARN, False), (A.ALLOW, False)],
)
def test_hides_value(action: RedactionAction, hides: bool) -> None:
    assert hides_value(action) is hides


CASES = [
    (FindingType.PII_EMAIL, "alice@example.com"),
    (FindingType.PII_PHONE, "+91 9876543210"),
    (FindingType.SECRET_API_KEY, "gsk_" + "Zq4Mw7Hx" * 3),
]


def _policy(finding_type: FindingType, action: RedactionAction) -> GuardrailPolicy:
    type_policy = TypePolicy(action=action)
    if finding_type.value.startswith("secret_"):
        return GuardrailPolicy(name="t", version="v", secrets=type_policy)
    return GuardrailPolicy(name="t", version="v", pii={finding_type: type_policy})


@pytest.mark.parametrize(("finding_type", "value"), CASES)
@pytest.mark.parametrize("action", list(RedactionAction))
def test_action_for_agrees_with_what_the_sanitizer_really_does(
    finding_type: FindingType, value: str, action: RedactionAction
) -> None:
    policy = _policy(finding_type, action)
    request = ChatCompletionRequest(
        model="m",
        messages=[ChatMessage(role="user", content=f"Contact: {value} thanks")],
    )
    content = sanitize_request(request, policy, Vault()).request.messages[0].content
    assert isinstance(content, str)
    assert action_for(policy, finding_type) is action
    assert (value in content) is (not hides_value(action))
