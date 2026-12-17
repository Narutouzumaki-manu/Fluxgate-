"""Apply redaction to a whole request under a policy (M1-4 step 3).

Returns a clean COPY; the caller's request is never modified. Message and tool-call IDs are
never touched (rewriting one would break the link between a tool call and its result).
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from guardrails.actions import action_for_detection
from guardrails.detection import Detection
from guardrails.findings import finding_from_detection
from guardrails.pii.redactor import sanitize_text
from guardrails.pii.vault import Vault
from guardrails.type_policy import type_policy
from shared.contracts.enums import ContentSource, FindingType, RedactionAction
from shared.contracts.guardrails import Finding, GuardrailPolicy
from shared.contracts.openai_models import ChatCompletionRequest, ChatMessage

__all__ = ["type_policy"]

# BLOCK is included on purpose: a blocked request should never be forwarded, but if one ever
# were, the value must not be visible.
_REDACT_ACTIONS = frozenset({RedactionAction.REDACT, RedactionAction.BLOCK})
_MAX_JSON_DEPTH = 32


class _TooDeep(Exception):
    pass


_SOURCE_BY_ROLE: dict[str, ContentSource] = {
    "system": ContentSource.SYSTEM,
    "developer": ContentSource.SYSTEM,
    "user": ContentSource.USER,
    "assistant": ContentSource.ASSISTANT,
    "tool": ContentSource.TOOL,
}


def source_for_role(role: str) -> ContentSource:
    """Where a message came from. An unknown role is treated as untrusted user text."""
    return _SOURCE_BY_ROLE.get(role, ContentSource.USER)


@dataclass(frozen=True)
class RedactedItem:
    """One redaction. Offsets are positions in the string that was sanitized, not the request."""

    message_index: int
    location: str
    detection: Detection


@dataclass(frozen=True)
class SanitizedRequest:
    request: ChatCompletionRequest
    items: tuple[RedactedItem, ...]
    findings: tuple[Finding, ...] = ()

    @property
    def redaction_count(self) -> int:
        return len(self.items)

    @property
    def counts(self) -> dict[str, int]:
        """How many of each finding type were redacted, e.g. {'pii_email': 2}."""
        return dict(Counter(item.detection.type.value for item in self.items))


class _Run:
    def __init__(self, policy: GuardrailPolicy, vault: Vault) -> None:
        self.policy = policy
        self.vault = vault
        self.items: list[RedactedItem] = []
        self.findings: list[Finding] = []
        self.source = ContentSource.USER

    def _should_redact(self, d: Detection) -> bool:
        if d.type == FindingType.CUSTOM:  # forged placeholders are always neutralized
            return True
        # A secret merged into another type's span must still obey the secrets policy.
        if d.never_restore and self.policy.secrets.action in _REDACT_ACTIONS:
            return True
        return type_policy(self.policy, d.type).action in _REDACT_ACTIONS

    def _restorable(self, finding_type: FindingType) -> bool:
        return type_policy(self.policy, finding_type).restore_in_response

    def _finding(
        self, s: str, d: Detection, action: RedactionAction, index: int, location: str
    ) -> Finding:
        plain = location == "content"
        finding = finding_from_detection(
            d,
            s[d.start : d.end],
            source=self.source,
            message_index=index,
            meta=None if plain else {"location": location},
            action=action,
        )
        # Offsets are inside this one string: they locate the value in the message only
        # when the string is the whole message content.
        return finding if plain else finding.model_copy(update={"span": None})

    def text(self, s: str, index: int, location: str) -> str:
        result = sanitize_text(
            s, self.vault, should_redact=self._should_redact, restorable=self._restorable
        )
        self.items.extend(RedactedItem(index, location, d) for d in result.redacted)
        for d in sorted((*result.redacted, *result.visible), key=lambda x: x.start):
            action = action_for_detection(self.policy, d)
            if action is not RedactionAction.ALLOW:
                self.findings.append(self._finding(s, d, action, index, location))
        return result.text

    def _walk(self, value: Any, index: int, location: str, depth: int) -> Any:
        if depth > _MAX_JSON_DEPTH:
            raise _TooDeep
        if isinstance(value, str):
            return self.text(value, index, location)
        if isinstance(value, list):
            return [self._walk(v, index, location, depth + 1) for v in value]
        if isinstance(value, dict):
            return {k: self._walk(v, index, location, depth + 1) for k, v in value.items()}
        if isinstance(value, int | float) and not isinstance(value, bool):
            text = str(value)  # a card or phone number can be sent as a JSON number
            cleaned = self.text(text, index, location)
            return value if cleaned == text else cleaned
        return value

    def arguments(self, raw: str, index: int, location: str) -> str:
        """Tool-call arguments are a JSON string: redact the values, keep the structure."""
        mark = len(self.items)
        found_mark = len(self.findings)
        duplicates = False

        def build(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            nonlocal duplicates
            obj = dict(pairs)
            duplicates = duplicates or len(obj) != len(pairs)
            return obj

        try:
            parsed = json.loads(raw, object_pairs_hook=build)
            cleaned = self._walk(parsed, index, location, 0)
        except (ValueError, RecursionError, _TooDeep):
            del self.items[mark:]
            del self.findings[found_mark:]
            return self.text(raw, index, location)  # not JSON, or too deep: plain text
        if len(self.items) == mark and not duplicates:
            return raw  # nothing found: leave the arguments exactly as sent
        # Re-serializing also drops the hidden earlier value of a duplicated key.
        return json.dumps(cleaned, ensure_ascii=False, separators=(",", ":"))

    def part(self, part: dict[str, Any], index: int, location: str) -> dict[str, Any]:
        text = part.get("text")
        if isinstance(text, str):
            return {**part, "text": self.text(text, index, f"{location}.text")}
        return part  # images and other parts are not inspected in the MVP

    def tool_call(self, call: dict[str, Any], index: int, location: str) -> dict[str, Any]:
        function = call.get("function")
        if isinstance(function, dict) and isinstance(function.get("arguments"), str):
            args = self.arguments(function["arguments"], index, f"{location}.function.arguments")
            return {**call, "function": {**function, "arguments": args}}
        custom = call.get("custom")
        if isinstance(custom, dict) and isinstance(custom.get("input"), str):
            text = self.text(custom["input"], index, f"{location}.custom.input")
            return {**call, "custom": {**custom, "input": text}}
        return call

    def message(self, index: int, msg: ChatMessage) -> ChatMessage:
        self.source = source_for_role(msg.role)
        update: dict[str, Any] = {}
        content = msg.content
        if isinstance(content, str):
            update["content"] = self.text(content, index, "content")
        elif isinstance(content, list):
            update["content"] = [
                self.part(p, index, f"content[{i}]") for i, p in enumerate(content)
            ]
        if msg.tool_calls:
            update["tool_calls"] = [
                self.tool_call(c, index, f"tool_calls[{i}]") for i, c in enumerate(msg.tool_calls)
            ]
        return msg.model_copy(update=update) if update else msg


def sanitize_request(
    request: ChatCompletionRequest, policy: GuardrailPolicy, vault: Vault
) -> SanitizedRequest:
    """A clean copy of `request`, safe to send to a provider. The original is not modified."""
    work = request.model_copy(deep=True)
    run = _Run(policy, vault)
    messages = [run.message(i, m) for i, m in enumerate(work.messages)]
    clean = work.model_copy(update={"messages": messages, "fluxgate": None})
    return SanitizedRequest(clean, tuple(run.items), tuple(run.findings))


@dataclass(frozen=True)
class SanitizedText:
    text: str
    redaction_count: int
    findings: tuple[Finding, ...]  # masks only; span None; message_index None
    counts: dict[str, int] = field(default_factory=dict)  # e.g. {'pii_email': 1}


def sanitize_extra_text(
    text: str, policy: GuardrailPolicy, vault: Vault, *, location: str
) -> SanitizedText:
    """Sanitize one text that is not a message (e.g. fluxgate.semantic_query).

    Uses the same rules and the same vault as sanitize_request. Offsets inside this one
    string locate nothing in the request, so the findings carry `location`, not a span.
    """
    run = _Run(policy, vault)
    cleaned = run.text(text, 0, location)
    findings = tuple(f.model_copy(update={"message_index": None}) for f in run.findings)
    counts = dict(Counter(item.detection.type.value for item in run.items))
    return SanitizedText(cleaned, len(run.items), findings, counts)
