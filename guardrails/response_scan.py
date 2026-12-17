"""Scan a non-streamed model answer (M1-8 step 6a).

Scan first, restore after: new sensitive values are hidden with non-restorable
placeholders, and only then are the placeholders this request's vault issued swapped back
for the caller. `scanned` is never restored and is the only version that may be cached.
Risk is an assessment, not a guarantee.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace
from typing import Any

from guardrails.actions import hides_value
from guardrails.detection import Detection
from guardrails.findings import finding_from_detection
from guardrails.pii.redactor import LOOKALIKE_RULE_ID, redact_spans, scan_text
from guardrails.pii.vault import Vault
from guardrails.restore import restore_response
from shared.contracts.enums import ContentSource, Decision, RedactionAction
from shared.contracts.guardrails import Finding, GuardrailPolicy
from shared.contracts.openai_models import ChatCompletionResponse, ChatMessage


@dataclass(frozen=True)
class ScannedResponse:
    scanned: ChatCompletionResponse  # new values hidden; placeholders NOT restored; cacheable
    client: ChatCompletionResponse  # placeholders restored where the vault allows
    findings: tuple[Finding, ...]
    redaction_count: int


def response_decision(policy: GuardrailPolicy, findings: Sequence[Finding]) -> Decision:
    if not findings:
        return Decision.ALLOW
    if policy.response_scan is RedactionAction.BLOCK:
        return Decision.BLOCK
    if policy.response_scan is RedactionAction.WARN:
        return Decision.WARN
    return Decision.ALLOW


class _Scan:
    def __init__(self, action: RedactionAction, vault: Vault) -> None:
        self.action = action
        self.hide = hides_value(action)
        self.vault = vault
        self.findings: list[Finding] = []
        self.count = 0
        self.choice = 0

    def text(self, s: str, location: str) -> str:
        view, found = scan_text(s)
        located: list[Detection] = [
            replace(d, start=start, end=end)
            for d in found
            if d.rule_id != LOOKALIKE_RULE_ID
            for start, end in [view.original_span(d.start, d.end)]
        ]
        if self.hide:
            hidden = redact_spans(s, located, self.vault)  # new values are never restorable
            out, reported = hidden.text, hidden.redacted
            self.count += len(reported)
        else:
            out, reported = s, tuple(located)
        if self.action is not RedactionAction.ALLOW:
            plain = location == "content"
            for d in reported:
                finding = finding_from_detection(
                    d,
                    s[d.start : d.end],
                    source=ContentSource.RESPONSE,
                    message_index=self.choice,
                    meta=None if plain else {"location": location},
                    action=self.action,
                )
                # Offsets are inside this one string: a span locates the value only for
                # plain message content.
                self.findings.append(
                    finding if plain else finding.model_copy(update={"span": None})
                )
        return out

    def part(self, part: dict[str, Any], location: str) -> dict[str, Any]:
        text = part.get("text")
        if isinstance(text, str):
            return {**part, "text": self.text(text, f"{location}.text")}
        return part  # images and other parts are not inspected in the MVP

    def call(self, call: dict[str, Any], location: str) -> dict[str, Any]:
        function = call.get("function")
        if isinstance(function, dict) and isinstance(function.get("arguments"), str):
            args = self.text(function["arguments"], f"{location}.function.arguments")
            return {**call, "function": {**function, "arguments": args}}
        custom = call.get("custom")
        if isinstance(custom, dict) and isinstance(custom.get("input"), str):
            text = self.text(custom["input"], f"{location}.custom.input")
            return {**call, "custom": {**custom, "input": text}}
        return call

    def message(self, msg: ChatMessage) -> ChatMessage:
        update: dict[str, Any] = {}
        content = msg.content
        if isinstance(content, str):
            update["content"] = self.text(content, "content")
        elif isinstance(content, list):
            update["content"] = [self.part(p, f"content[{i}]") for i, p in enumerate(content)]
        if msg.tool_calls:
            update["tool_calls"] = [
                self.call(c, f"tool_calls[{i}]") for i, c in enumerate(msg.tool_calls)
            ]
        return msg.model_copy(update=update) if update else msg


def scan_response_body(
    response: ChatCompletionResponse, policy: GuardrailPolicy, vault: Vault
) -> ScannedResponse:
    """Scan every choice, then restore for the caller. The input response is not modified."""
    run = _Scan(policy.response_scan, vault)
    choices = []
    for index, choice in enumerate(response.choices):
        run.choice = index
        choices.append(choice.model_copy(update={"message": run.message(choice.message)}))
    scanned = response.model_copy(update={"choices": choices})
    client = restore_response(scanned, vault)
    return ScannedResponse(scanned, client, tuple(run.findings), run.count)
