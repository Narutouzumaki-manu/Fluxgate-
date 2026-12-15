"""Which action a policy gives each finding type (M1-8 step 2).

Sensitive-data types follow the policy through sanitize.type_policy (one source of
truth). Detection-only types (injection, obfuscation) carry no value to hide: their
effect on the decision comes from the risk score, so their action is ALLOW.
"""

from __future__ import annotations

from guardrails.detection import Detection
from guardrails.type_policy import type_policy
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


_STRICTNESS: dict[RedactionAction, int] = {
    RedactionAction.ALLOW: 0,
    RedactionAction.WARN: 1,
    RedactionAction.REDACT: 2,
    RedactionAction.BLOCK: 3,
}


def _stricter(a: RedactionAction, b: RedactionAction) -> RedactionAction:
    return a if _STRICTNESS[a] >= _STRICTNESS[b] else b


def action_for_detection(policy: GuardrailPolicy, detection: Detection) -> RedactionAction:
    """The action for one detection, following the same rules as the sanitizer.

    Strictest of: the type's action; REDACT for forged placeholders (CUSTOM); the secrets
    action when a secret was merged into this span (never_restore).
    """
    action = action_for(policy, detection.type)
    if detection.type is FindingType.CUSTOM:
        action = _stricter(action, RedactionAction.REDACT)
    if detection.never_restore:
        action = _stricter(action, policy.secrets.action)
    return action
