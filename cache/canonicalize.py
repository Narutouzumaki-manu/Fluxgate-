"""Canonical form of a chat request: the input of the exact-cache key (M1-9).

Requests that must get the same answer map to the same bytes. When unsure, a field is KEPT,
so a mistake costs a missed cache hit, never a wrong one. Defaults are NOT injected: an
explicit temperature of 1 differs from an omitted temperature. cache_scope belongs to the
key (keys.py), not to these bytes. The bytes are only ever hashed, never stored or logged.
"""

from __future__ import annotations

import math
from typing import Any

import orjson

from shared.contracts.openai_models import ChatCompletionRequest, ChatMessage

_EXCLUDED = frozenset({"stream", "stream_options", "user", "fluxgate"})
_MAX_DEPTH = 64
_EXACT_FLOAT_LIMIT = 2**53  # whole-number floats below this convert to int without loss


def _normalize(value: Any, depth: int = 0) -> Any:
    if depth > _MAX_DEPTH:
        raise ValueError("request is nested too deeply to canonicalize")
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise ValueError("request contains a non-string dictionary key")
        return {key: _normalize(item, depth + 1) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_normalize(item, depth + 1) for item in value]
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("request contains a non-finite number")
        if value.is_integer() and abs(value) < _EXACT_FLOAT_LIMIT:
            return int(value)
    return value


def _is_plain_text_part(part: dict[str, Any]) -> bool:
    return (
        part.keys() == {"type", "text"} and part["type"] == "text" and isinstance(part["text"], str)
    )


def _content_form(content: str | list[dict[str, Any]] | None) -> Any:
    if content is None:
        return None
    if isinstance(content, str):
        return content.rstrip()
    if content and all(_is_plain_text_part(part) for part in content):
        return "".join(part["text"] for part in content).rstrip()
    return content  # images, other part keys, an empty list: kept as they are


def _message_form(message: ChatMessage) -> dict[str, Any]:
    form: dict[str, Any] = {"role": message.role}
    content = _content_form(message.content)
    if content is not None:
        form["content"] = content
    if message.name is not None:
        form["name"] = message.name
    if message.tool_calls is not None:
        form["tool_calls"] = message.tool_calls
    if message.tool_call_id is not None:
        form["tool_call_id"] = message.tool_call_id
    for key, value in (message.model_extra or {}).items():
        if value is not None:
            form[key] = value  # unknown message fields are kept
    return form


def plain_text(message: ChatMessage) -> str | None:
    """The message text if the content is a string or only plain text parts, else None."""
    content = _content_form(message.content)
    return content if isinstance(content, str) else None


def canonical_form(request: ChatCompletionRequest) -> dict[str, Any]:
    """The request reduced to what can change the answer. Not yet serialized."""
    data = {
        key: value
        for key, value in request.model_dump(exclude={"messages", "fluxgate"}).items()
        if value is not None and key not in _EXCLUDED
    }
    max_tokens = data.pop("max_tokens", None)
    max_completion_tokens = data.pop("max_completion_tokens", None)
    if (
        max_tokens is not None
        and max_completion_tokens is not None
        and (max_tokens != max_completion_tokens)
    ):
        data["max_tokens"] = max_tokens  # two different limits: keep both, do not guess
        data["max_completion_tokens"] = max_completion_tokens
    else:
        limit = max_completion_tokens if max_completion_tokens is not None else max_tokens
        if limit is not None:
            data["max_tokens"] = limit
    stop = data.get("stop")
    if isinstance(stop, str):
        data["stop"] = [stop]
    elif isinstance(stop, list):
        data["stop"] = sorted(stop)
    data["messages"] = [_message_form(message) for message in request.messages]
    result: dict[str, Any] = _normalize(data)
    return result


def canonical_request_bytes(request: ChatCompletionRequest) -> bytes:
    """Compact JSON with sorted keys. Raises ValueError if the request cannot be canonicalized."""
    form = canonical_form(request)
    try:
        payload: bytes = orjson.dumps(form, option=orjson.OPT_SORT_KEYS)
    except orjson.JSONEncodeError as error:
        raise ValueError("request cannot be serialized canonically") from error
    return payload
