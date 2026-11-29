"""Restore placeholders in a model's answer (M1-4 step 4).

Only the restoring step. The pipeline order (scan the answer FIRST, restore AFTER, and
never pass restored values to the cache) is M1-8's job. Returns a copy; the response that
was passed in is not modified.
"""

from __future__ import annotations

import json
from typing import Any

from guardrails.pii.vault import Vault
from shared.contracts.openai_models import ChatCompletionResponse, ChatMessage


def _json_escape(value: str) -> str:
    """The inside of a JSON string literal for `value` (no surrounding quotes)."""
    return json.dumps(value, ensure_ascii=False)[1:-1]


def _restore_part(part: dict[str, Any], vault: Vault) -> dict[str, Any]:
    text = part.get("text")
    if isinstance(text, str):
        return {**part, "text": vault.restore(text)}
    return part


def _restore_call(call: dict[str, Any], vault: Vault) -> dict[str, Any]:
    function = call.get("function")
    if isinstance(function, dict) and isinstance(function.get("arguments"), str):
        args = vault.restore(function["arguments"], escape=_json_escape)
        return {**call, "function": {**function, "arguments": args}}
    custom = call.get("custom")
    if isinstance(custom, dict) and isinstance(custom.get("input"), str):
        return {**call, "custom": {**custom, "input": vault.restore(custom["input"])}}
    return call


def _restore_message(msg: ChatMessage, vault: Vault) -> ChatMessage:
    update: dict[str, Any] = {}
    content = msg.content
    if isinstance(content, str):
        update["content"] = vault.restore(content)
    elif isinstance(content, list):
        update["content"] = [_restore_part(p, vault) for p in content]
    if msg.tool_calls:
        update["tool_calls"] = [_restore_call(c, vault) for c in msg.tool_calls]
    return msg.model_copy(update=update) if update else msg


def restore_response(response: ChatCompletionResponse, vault: Vault) -> ChatCompletionResponse:
    """A copy of `response` with restorable placeholders swapped back for their values."""
    choices = [
        choice.model_copy(update={"message": _restore_message(choice.message, vault)})
        for choice in response.choices
    ]
    return response.model_copy(update={"choices": choices})
