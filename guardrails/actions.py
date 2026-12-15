"""Which action a policy gives each finding type (M1-8 step 2).

Sensitive-data types follow the policy through sanitize.type_policy (one source of
truth). Detection-only types (injection, obfuscation) carry no value to hide: their
effect on the decision comes from the risk score, so their action is ALLOW.
"""

from __future__ import annotations

from guardrails.sanitize import type_policy
from shared.contracts.enums import FindingType, RedactionAction
from shared.contracts.guardrails import GuardrailPolicy

SENSITIVE_TYPES: frozenset[FindingType] = frozenset(
    {
        FindingType.PII_EMAIL,
        FindingType.PII_PHONE,
        FindingType.PII_AADHAAR,
        FindingType.PII_PAN,
        FindingType.PII_CARD,
        FindingType.SECRET_API_KEY,
        FindingType.SECRET_TOKEN,
        FindingType.SECRET_PRIVATE_KEY,
        FindingType.SECRET_HIGH_ENTROPY,
        FindingType.CUSTOM,
    }
)

DETECTION_ONLY_TYPES: frozenset[FindingType] = frozenset(
    {
        FindingType.PROMPT_INJECTION,
        FindingType.JAILBREAK,
        FindingType.INDIRECT_INJECTION,
        FindingType.PROMPT_LEAK_ATTEMPT,
        FindingType.OBFUSCATION,
    }
)

_HIDING_ACTIONS = frozenset({RedactionAction.REDACT, RedactionAction.BLOCK})


def hides_value(action: RedactionAction) -> bool:
    """True when a request with this action must not show the value to the provider."""
    return action in _HIDING_ACTIONS


def action_for(policy: GuardrailPolicy, finding_type: FindingType) -> RedactionAction:
    if finding_type in SENSITIVE_TYPES:
        return type_policy(policy, finding_type).action
    if finding_type in DETECTION_ONLY_TYPES:
        return RedactionAction.ALLOW
    raise ValueError(f"unclassified finding type: {finding_type!r}")
