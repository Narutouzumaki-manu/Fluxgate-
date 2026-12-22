"""L2 semantic lookup (TRD A7.4): nearest neighbours first, then every safety check."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass

from cache.embedding import TextEmbedder
from cache.entity_guard import entity_guard_mismatch
from cache.faiss_index import FaissIndexes
from cache.l1_memory import wall_clock_ms
from cache.store import CacheStore, StoredEntry
from cache.vectors import VectorStore
from shared.contracts.enums import CacheBypassReason
from shared.contracts.guardrails import GuardrailResult
from shared.contracts.openai_models import ChatCompletionRequest

FINGERPRINT = "fingerprint"
ENTITY_GUARD = "entity_guard"
MAX_TOKENS = "max_tokens"


def request_max_tokens(request: ChatCompletionRequest) -> int | None:
    if request.max_completion_tokens is not None:
        return request.max_completion_tokens
    return request.max_tokens


def _has_tools(request: ChatCompletionRequest) -> bool:
    return bool(request.tools) or any(
        m.role == "tool" or bool(m.tool_calls) for m in request.messages
    )


def _is_multimodal(request: ChatCompletionRequest) -> bool:
    for message in request.messages:
        if isinstance(message.content, list) and any(
            part.get("type") != "text" for part in message.content
        ):
            return True
    return False


def l2_bypass_reason(
    request: ChatCompletionRequest, inbound: GuardrailResult, *, max_temperature: float
) -> CacheBypassReason | None:
    """Why this request may not use the semantic cache, or None if it may."""
    if inbound.redaction_count > 0:
        return CacheBypassReason.PII_OR_SECRET_PRESENT
    if not inbound.cache_clean:
        return CacheBypassReason.GUARDRAIL_NOT_CLEAN
    if _has_tools(request):
        return CacheBypassReason.TOOLS_PRESENT
    if _is_multimodal(request):
        return CacheBypassReason.MULTIMODAL
    if (request.n or 1) > 1:
        return CacheBypassReason.N_GREATER_THAN_ONE
    temperature = 1.0 if request.temperature is None else request.temperature
    if temperature > max_temperature:
        return CacheBypassReason.HIGH_TEMPERATURE
    return None


@dataclass(frozen=True, slots=True)
class L2Hit:
    entry: StoredEntry
    similarity: float
    age_seconds: int
    ttl_remaining_seconds: int


@dataclass(frozen=True, slots=True)
class L2Result:
    hit: L2Hit | None
    near_miss_similarity: float | None  # best score among candidates that were not served
    compat_mismatch: str | None  # first reason a close candidate was refused
    embed_ms: float
    search_ms: float  # includes the one-time lazy index load of a tenant


def _refusal(
    cached_query: str, text: str, row_compat: str, compat: str, row_tokens: int, limit: int | None
) -> str | None:
    if row_compat != compat:
        return FINGERPRINT
    if entity_guard_mismatch(text, cached_query) is not None:
        return ENTITY_GUARD
    if limit is not None and limit < row_tokens:
        return MAX_TOKENS
    return None


class L2Lookup:
    def __init__(
        self,
        embedder: TextEmbedder,
        indexes: FaissIndexes,
        vectors: VectorStore,
        store: CacheStore,
        *,
        threshold: float,
        top_k: int,
        now_ms: Callable[[], int] = wall_clock_ms,
    ) -> None:
        self._embedder = embedder
        self._indexes = indexes
        self._vectors = vectors
        self._store = store
        self._threshold = threshold
        self._top_k = top_k
        self._now_ms = now_ms

    async def lookup(
        self, tenant_id: str, text: str, compat: str, max_tokens: int | None
    ) -> L2Result:
        t0 = time.perf_counter()
        query = await self._embedder.embed(text)
        t1 = time.perf_counter()
        await self._vectors.load_tenant(tenant_id)
        found = await self._indexes.search(tenant_id, query, self._top_k)
        t2 = time.perf_counter()
        embed_ms, search_ms = (t1 - t0) * 1000.0, (t2 - t1) * 1000.0
        rows = await self._vectors.candidates([vec_id for vec_id, _ in found])
        now = self._now_ms()
        mismatch: str | None = None
        for vec_id, similarity in found:
            if similarity <= self._threshold:
                break  # strictly greater than the threshold is required
            row = rows.get(vec_id)
            if (
                row is None
                or row.tenant_id != tenant_id
                or row.expires_at <= now
                or not row.l2_eligible
                or row.semantic_query is None
            ):
                continue
            reason = _refusal(
                row.semantic_query, text, row.compat_hash, compat, row.completion_tokens, max_tokens
            )
            if reason is not None:
                mismatch = mismatch or reason
                continue
            loaded = await self._store.get_exact(tenant_id, row.exact_key, now)
            if loaded.entry is None:
                continue
            entry = loaded.entry
            hit = L2Hit(
                entry=entry,
                similarity=similarity,
                age_seconds=max(0, (now - entry.created_at) // 1000),
                ttl_remaining_seconds=max(0, (entry.expires_at - now) // 1000),
            )
            return L2Result(hit, None, None, embed_ms, search_ms)
        near_miss = found[0][1] if found else None
        return L2Result(None, near_miss, mismatch, embed_ms, search_ms)
