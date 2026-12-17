"""A stream redactor that follows the guardrail policy (M1-8 step 6b).

Limits: a stream cannot block (bytes are already sent), so BLOCK hides values like REDACT;
under WARN and ALLOW values stay visible and the redactor reports nothing.
"""

from __future__ import annotations

from guardrails.actions import hides_value
from guardrails.detection import Detection
from guardrails.pii.vault import Vault
from guardrails.stream.sliding_window import SlidingWindowRedactor
from shared.contracts.guardrails import GuardrailPolicy


def stream_redactor_for(policy: GuardrailPolicy, vault: Vault | None) -> SlidingWindowRedactor:
    hide = hides_value(policy.response_scan)

    def should_redact(_: Detection) -> bool:
        return hide

    return SlidingWindowRedactor(Vault() if vault is None else vault, should_redact=should_redact)
