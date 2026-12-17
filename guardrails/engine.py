"""Guardrail engine: inbound analysis, response scan and stream redaction (M1-8).

Detection is a risk assessment, not a guarantee. Known limits (see the handoff notes):
a stream cannot block; the response scan runs on the event loop.
"""

from __future__ import annotations

import time

from guardrails.inbound import run_inbound
from guardrails.pii.vault import Vault
from guardrails.policy import load_policy
from guardrails.response_scan import response_decision, scan_response_body
from guardrails.stream.policy import stream_redactor_for
from guardrails.stream.sliding_window import SlidingWindowRedactor
from shared.config import Settings
from shared.contracts.context import RequestContext
from shared.contracts.enums import Decision
from shared.contracts.guardrails import (
    GuardrailPolicy,
    GuardrailResult,
    ResponseScanResult,
)
from shared.contracts.openai_models import ChatCompletionRequest, ChatCompletionResponse
from shared.contracts.protocols import GuardrailEngine
from shared.errors import ConfigError


class PolicyGuardrailEngine:
    def __init__(
        self,
        policies: dict[str, GuardrailPolicy],
        default_name: str,
        *,
        timeout_ms: int,
        offload_chars: int,
    ) -> None:
        self._policies = policies
        self._default_name = default_name
        self._timeout_ms = timeout_ms
        self._offload_chars = offload_chars

    @property
    def policy_version(self) -> str:
        return self._policies[self._default_name].version

    def _policy_for(self, ctx: RequestContext) -> GuardrailPolicy:
        name = ctx.tenant.guardrail_policy
        policy = self._policies.get(name)
        if policy is None:
            raise ConfigError(f"Unknown guardrail policy: {name!r}")
        return policy

    async def inspect_inbound(
        self, ctx: RequestContext, request: ChatCompletionRequest
    ) -> GuardrailResult:
        # Resolved outside run_inbound: a bad policy name is a config error, not a scan failure.
        policy = self._policy_for(ctx)
        return await run_inbound(
            request,
            policy,
            ctx.request_id,
            timeout_ms=self._timeout_ms,
            offload_chars=self._offload_chars,
        )

    def new_stream_redactor(
        self, ctx: RequestContext, inbound: GuardrailResult
    ) -> SlidingWindowRedactor:
        return stream_redactor_for(self._policy_for(ctx), inbound.vault)

    async def scan_response(
        self,
        ctx: RequestContext,
        response: ChatCompletionResponse,
        inbound: GuardrailResult,
    ) -> ResponseScanResult:
        policy = self._policy_for(ctx)
        started = time.perf_counter()
        try:
            vault = inbound.vault if isinstance(inbound.vault, Vault) else Vault()
            scanned = scan_response_body(response, policy, vault)
        except Exception:
            # Fail closed, following the policy. The reason would only name the cause,
            # and the contract has no field for it yet.
            return ResponseScanResult(
                decision=policy.on_internal_error,
                latency_ms=(time.perf_counter() - started) * 1000,
            )
        text = None
        if scanned.scanned.choices:
            content = scanned.scanned.choices[0].message.content
            text = content if isinstance(content, str) else None
        decision = response_decision(policy, scanned.findings)
        blocked = decision is Decision.BLOCK
        return ResponseScanResult(
            decision=decision,
            findings=list(scanned.findings),
            redaction_count=scanned.redaction_count,
            sanitized_text=None if blocked else text,
            scanned_response=None if blocked else scanned.scanned,
            client_response=None if blocked else scanned.client,
            latency_ms=(time.perf_counter() - started) * 1000,
        )


def build_guardrail_engine(settings: Settings) -> GuardrailEngine:
    """Load and check every policy file, then return the engine. Fails fast on any problem."""
    policies: dict[str, GuardrailPolicy] = {}
    for path in sorted(settings.policies_dir.glob("*.yaml")):
        policies[path.stem] = load_policy(path.stem, settings.policies_dir)
    if settings.policy not in policies:
        raise ConfigError(
            f"Default policy {settings.policy!r} not found in {settings.policies_dir}"
        )
    return PolicyGuardrailEngine(
        policies,
        settings.policy,
        timeout_ms=settings.guardrail_timeout_ms,
        offload_chars=settings.offload_chars,
    )
