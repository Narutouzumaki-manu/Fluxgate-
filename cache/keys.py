"""Cache keys (M1-9 step 2): the exact key for L1, the compatibility hash for L2.

Fields are length-prefixed before hashing, so no choice of tenant, policy or scope text can
shift a boundary between fields. When unsure a field is KEPT: a mistake costs a missed hit,
never a wrong answer. The compat hash is computed from the SANITIZED request.
"""

from __future__ import annotations

import hashlib
from typing import Any

import orjson

from cache.canonicalize import canonical_form, canonical_request_bytes, plain_text
from shared.contracts.openai_models import ChatCompletionRequest

EXACT_PREFIX = b"fg1"
COMPAT_PREFIX = b"fgc1"
MAX_SEMANTIC_QUERY_CHARS = 1000
_OPERATOR_ROLES = frozenset({"system", "developer"})
# max_tokens is checked separately at serve time (a cached answer must fit the caller's limit).
_NOT_PARAMS = frozenset(
    {
        "messages",
        "model",
        "tools",
        "tool_choice",
        "response_format",
        "max_tokens",
        "max_completion_tokens",
    }
)


def _digest(prefix: bytes, fields: list[bytes]) -> str:
    hasher = hashlib.sha256(prefix)
    for field in fields:
        hasher.update(len(field).to_bytes(8, "big"))
        hasher.update(field)
    return hasher.hexdigest()


def _stable(value: Any) -> bytes:
    data: bytes = orjson.dumps(value, option=orjson.OPT_SORT_KEYS)
    return data


def cache_scope_of(request: ChatCompletionRequest) -> str:
    options = request.fluxgate
    return "" if options is None or options.cache_scope is None else options.cache_scope


def exact_key(tenant_id: str, policy_version: str, cache_scope: str, canonical: bytes) -> str:
    if not tenant_id:
        raise ValueError("tenant_id must not be empty")
    fields = [tenant_id.encode(), policy_version.encode(), cache_scope.encode(), canonical]
    return _digest(EXACT_PREFIX, fields)


def make_exact_key(request: ChatCompletionRequest, tenant_id: str, policy_version: str) -> str:
    """The L1 key of a RAW request. Raises ValueError if it cannot be canonicalized."""
    return exact_key(
        tenant_id, policy_version, cache_scope_of(request), canonical_request_bytes(request)
    )


def compat_hash(
    request: ChatCompletionRequest,
    tenant_id: str,
    policy_version: str,
    *,
    cache_scope: str = "",
    context_fingerprint: str | None = None,
) -> str:
    """Hash of everything except the final question that must match for an L2 hit."""
    if not tenant_id:
        raise ValueError("tenant_id must not be empty")
    form = canonical_form(request)
    messages = form["messages"]
    system = [m for m in messages if m["role"] in _OPERATOR_ROLES]
    # The final user message is the question; everything before it is context. A request
    # that does not end with a user message keeps ALL messages as context.
    context_messages = messages[:-1] if messages[-1]["role"] == "user" else messages
    if context_fingerprint:
        context = b"fp:" + context_fingerprint.encode()
    else:
        context = b"msgs:" + _stable(context_messages)
    params = {key: value for key, value in form.items() if key not in _NOT_PARAMS}
    tools = {"tools": form.get("tools"), "tool_choice": form.get("tool_choice")}
    fields = [
        tenant_id.encode(),
        policy_version.encode(),
        str(form["model"]).encode(),
        _stable(system),
        context,
        _stable(params),
        _stable(tools),
        _stable(form.get("response_format")),
        cache_scope.encode(),
    ]
    return _digest(COMPAT_PREFIX, fields)


def semantic_query_text(
    sanitized: ChatCompletionRequest, sanitized_semantic_query: str | None = None
) -> str | None:
    """The text L2 embeds: the sanitized semantic query, else the final user message."""
    text = sanitized_semantic_query
    if not text:
        last = sanitized.messages[-1]
        text = plain_text(last) if last.role == "user" else None
    if not text or not text.strip():
        return None
    return text[:MAX_SEMANTIC_QUERY_CHARS]
