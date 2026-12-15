"""Tests for type_policy after the move (M1-8 step 3b-3a)."""

from __future__ import annotations

import pytest

from guardrails import sanitize
from guardrails import type_policy as type_policy_module
from guardrails.type_policy import type_policy
from shared.contracts.enums import FindingType, RedactionAction
from shared.contracts.guardrails import GuardrailPolicy, TypePolicy

A = RedactionAction
POLICY = GuardrailPolicy(
    name="t",
    version="v",
    pii={FindingType.PII_EMAIL: TypePolicy(action=A.WARN, restore_in_response=True)},
    secrets=TypePolicy(action=A.BLOCK),
)


def test_sanitize_still_exposes_the_same_function() -> None:
    assert sanitize.type_policy is type_policy_module.type_policy


def test_a_listed_pii_type_uses_its_entry() -> None:
    assert type_policy(POLICY, FindingType.PII_EMAIL) == TypePolicy(
        action=A.WARN, restore_in_response=True
    )


@pytest.mark.parametrize(
    "finding_type",
    [
        FindingType.SECRET_API_KEY,
        FindingType.SECRET_TOKEN,
        FindingType.SECRET_PRIVATE_KEY,
        FindingType.SECRET_HIGH_ENTROPY,
    ],
)
def test_secret_types_use_the_secrets_entry(finding_type: FindingType) -> None:
    assert type_policy(POLICY, finding_type).action is A.BLOCK


@pytest.mark.parametrize(
    "finding_type", [FindingType.PII_PHONE, FindingType.PII_CARD, FindingType.CUSTOM]
)
def test_an_unlisted_type_is_redacted_and_not_restored(finding_type: FindingType) -> None:
    result = type_policy(POLICY, finding_type)
    assert result.action is A.REDACT
    assert result.restore_in_response is False
