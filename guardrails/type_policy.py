"""Policy lookup by finding type (shared by the sanitizer and the action rules)."""

from __future__ import annotations

from shared.contracts.enums import FindingType
from shared.contracts.guardrails import GuardrailPolicy, TypePolicy


def type_policy(policy: GuardrailPolicy, finding_type: FindingType) -> TypePolicy:
    """The policy for a finding type. A type the policy does not list is redacted."""
    if finding_type.value.startswith("secret_"):
        return policy.secrets
    return policy.pii.get(finding_type, TypePolicy())
