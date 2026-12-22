"""Cache engine: exact (L1) and semantic (L2) lookups are real; storing and invalidation come later.

Until M1-11 adds the eligibility rules, maybe_store stores NOTHING, so tests fill the cache
through engine.l1.store() or engine.store_semantic_entry(). An error never breaks a request:
it becomes BYPASS(CACHE_ERROR).
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Callable
from typing import Any

import aiosqlite

from cache.embedding import EmbeddingService, TextEmbedder
from cache.faiss_index import FaissIndexes
from cache.keys import cache_scope_of, compat_hash, make_exact_key, semantic_query_text
from cache.l1 import L1Cache
from cache.l1_memory import L1Memory, wall_clock_ms
from cache.l2_semantic import L2Lookup, l2_bypass_reason, request_max_tokens
from cache.store import CacheStore, NewEntry
from cache.vectors import VectorStore
from shared.config import Settings
from shared.contracts.cache import CacheKeys, CacheResult, CacheStoreRequest, StoreDecision
from shared.contracts.context import RequestContext
from shared.contracts.enums import CacheBypassReason, CacheOutcome
from shared.contracts.guardrails import GuardrailResult
from shared.contracts.openai_models import ChatCompletionRequest
from shared.contracts.protocols import CacheEngine
from shared.ids import new_ulid


def _ms_since(started: float) -> float:
    return (time.perf_counter() - started) * 1000


class TieredCacheEngine:
    def __init__(
        self,
        settings: Settings,
        db: aiosqlite.Connection,
        *,
        now_ms: Callable[[], int] = wall_clock_ms,
        embedder: TextEmbedder | None = None,
    ) -> None:
        self._settings = settings
        self._now_ms = now_ms
        self._store = CacheStore(db)
        memory = L1Memory(
            max_entries=settings.l1_max_entries, max_bytes=settings.l1_max_bytes, now_ms=now_ms
        )
        self.l1 = L1Cache(self._store, memory, now_ms=now_ms)
        self._owned_embedder: EmbeddingService | None = None
        if embedder is None:
            # The model loads lazily on the first embed, so building the engine stays cheap.
            self._owned_embedder = EmbeddingService(
                settings.embed_model_path, threads=settings.cpu_threads
            )
            embedder = self._owned_embedder
        self._embedder = embedder
        self._indexes = FaissIndexes()
        self._vectors = VectorStore(db, self._indexes, model_name=embedder.model_name)
        self.l2 = L2Lookup(
            embedder,
            self._indexes,
            self._vectors,
            self._store,
            threshold=settings.l2_threshold,
            top_k=settings.l2_top_k,
            now_ms=now_ms,
        )
        self._counts: dict[str, Counter[str]] = {}

    def close(self) -> None:
        """Stop the FAISS thread and the embedding pool. Call once at shutdown."""
        self._indexes.close()
        if self._owned_embedder is not None:
            self._owned_embedder.close()

    async def warm_up(self) -> float:
        """Load the embedding model with one dummy text; returns milliseconds (for /readyz)."""
        started = time.perf_counter()
        await self._embedder.embed("warm up")
        return _ms_since(started)

    def _count(self, tenant_id: str, name: str) -> None:
        self._counts.setdefault(tenant_id, Counter())[name] += 1

    def _bypass(
        self,
        tenant_id: str,
        reason: CacheBypassReason,
        started: float,
        counter: str = "bypasses",
    ) -> CacheResult:
        self._count(tenant_id, counter)
        return CacheResult(
            outcome=CacheOutcome.BYPASS, bypass_reason=reason, latency_ms=_ms_since(started)
        )

    def compat_for(
        self,
        sanitized: ChatCompletionRequest,
        tenant_id: str,
        policy_version: str,
        cache_scope: str | None,
    ) -> str:
        """The compat fingerprint. Lookup and (later) store must both use this one function."""
        return compat_hash(
            sanitized,
            tenant_id,
            policy_version,
            cache_scope=cache_scope or "",
            context_fingerprint=None,
        )

    async def lookup_exact(
        self, ctx: RequestContext, request: ChatCompletionRequest, policy_version: str
    ) -> CacheResult:
        started = time.perf_counter()
        tenant_id = ctx.tenant.tenant_id
        if not self._settings.cache_enabled or not ctx.tenant.cache_enabled:
            return self._bypass(tenant_id, CacheBypassReason.CACHE_DISABLED, started)
        options = request.fluxgate
        if options is not None and options.cache == "bypass":
            return self._bypass(tenant_id, CacheBypassReason.CLIENT_OPT_OUT, started)
        try:
            exact_key = make_exact_key(request, tenant_id, policy_version)
            keys = CacheKeys(exact_key=exact_key, cache_scope=cache_scope_of(request) or None)
            lookup = await self.l1.lookup(tenant_id, exact_key)
        except Exception:
            # Fail open: a cache problem must never fail the request.
            self._count(tenant_id, "errors")
            return self._bypass(tenant_id, CacheBypassReason.CACHE_ERROR, started)
        if lookup.integrity_failed:
            self._count(tenant_id, "integrity_failures")  # the gateway raises the audit event
        hit = lookup.hit
        if hit is None:
            self._count(tenant_id, "misses")
            return CacheResult(outcome=CacheOutcome.MISS, keys=keys, latency_ms=_ms_since(started))
        response = hit.response  # already a private copy
        response.id = f"chatcmpl-fg-{new_ulid()}"
        response.created = self._now_ms() // 1000
        self._count(tenant_id, "l1_hits")
        return CacheResult(
            outcome=CacheOutcome.HIT_L1,
            response=response,
            entry_id=hit.entry_id,
            age_seconds=hit.age_seconds,
            ttl_remaining_seconds=hit.ttl_remaining_seconds,
            keys=keys,
            latency_ms=_ms_since(started),
        )

    async def lookup_semantic(
        self,
        ctx: RequestContext,
        sanitized: ChatCompletionRequest,
        inbound: GuardrailResult,
        keys: CacheKeys,
    ) -> CacheResult:
        started = time.perf_counter()
        tenant_id = ctx.tenant.tenant_id
        if not self._settings.cache_enabled or not ctx.tenant.cache_enabled:
            return self._bypass(tenant_id, CacheBypassReason.CACHE_DISABLED, started, "l2_bypasses")
        options = sanitized.fluxgate  # normally stripped by the guardrails; checked just in case
        if options is not None and options.cache != "auto":
            return self._bypass(tenant_id, CacheBypassReason.CLIENT_OPT_OUT, started, "l2_bypasses")
        reason = l2_bypass_reason(
            sanitized, inbound, max_temperature=self._settings.l2_max_temperature
        )
        if reason is not None:
            return self._bypass(tenant_id, reason, started, "l2_bypasses")
        text = semantic_query_text(sanitized, inbound.sanitized_semantic_query)
        if text is None:
            return self._bypass(tenant_id, CacheBypassReason.CACHE_DISABLED, started, "l2_bypasses")
        try:
            compat = self.compat_for(sanitized, tenant_id, inbound.policy_version, keys.cache_scope)
            result = await self.l2.lookup(tenant_id, text, compat, request_max_tokens(sanitized))
        except Exception:
            # Fail open: embedding, FAISS or SQLite trouble becomes a bypass, never a failure.
            self._count(tenant_id, "errors")
            return self._bypass(tenant_id, CacheBypassReason.CACHE_ERROR, started, "l2_bypasses")
        full_keys = keys.model_copy(update={"compat_hash": compat})
        hit = result.hit
        if hit is None:
            self._count(tenant_id, "l2_misses")
            return CacheResult(
                outcome=CacheOutcome.MISS,
                near_miss_similarity=result.near_miss_similarity,
                compat_mismatch=result.compat_mismatch,
                keys=full_keys,
                embed_ms=result.embed_ms,
                search_ms=result.search_ms,
                latency_ms=_ms_since(started),
            )
        response = hit.entry.response  # loaded fresh from SQLite, so it is a private object
        response.id = f"chatcmpl-fg-{new_ulid()}"
        response.created = self._now_ms() // 1000
        self._count(tenant_id, "l2_hits")
        return CacheResult(
            outcome=CacheOutcome.HIT_L2,
            response=response,
            entry_id=hit.entry.entry_id,
            similarity=hit.similarity,
            age_seconds=hit.age_seconds,
            ttl_remaining_seconds=hit.ttl_remaining_seconds,
            keys=full_keys,
            embed_ms=result.embed_ms,
            search_ms=result.search_ms,
            latency_ms=_ms_since(started),
        )

    async def store_semantic_entry(self, entry: NewEntry) -> str:
        """Save an entry (L1 + SQLite) and its embedding. Internal: M1-11's maybe_store calls
        this only AFTER the eligibility and poisoning checks. Returns the stored entry id."""
        if entry.semantic_query is None:
            raise ValueError("a semantic entry needs semantic_query")
        vector = await self._embedder.embed(entry.semantic_query)
        entry_id = await self.l1.store(entry)
        await self._vectors.put(entry_id, entry.tenant_id, vector)
        return entry_id

    async def maybe_store(self, req: CacheStoreRequest) -> StoreDecision:
        # Stores nothing until M1-11 adds the eligibility and poisoning checks.
        return StoreDecision(stored=False, ineligible_reasons=[CacheBypassReason.CACHE_DISABLED])

    async def invalidate(
        self,
        tenant_id: str,
        *,
        entry_id: str | None = None,
        model: str | None = None,
        all_entries: bool = False,
    ) -> int:
        return 0  # M1-11

    async def stats(self, tenant_id: str) -> dict[str, Any]:
        counts = self._counts.get(tenant_id, Counter())
        try:
            entries, stats_error = await self._store.count(tenant_id), False
        except Exception:
            entries, stats_error = 0, True
        return {
            "tenant_id": tenant_id,
            "entries": entries,
            "l1_hits": counts["l1_hits"],
            "l2_hits": counts["l2_hits"],
            "misses": counts["misses"],
            "l2_misses": counts["l2_misses"],
            "bypasses": counts["bypasses"],
            "l2_bypasses": counts["l2_bypasses"],
            "errors": counts["errors"],
            "integrity_failures": counts["integrity_failures"],
            "stats_error": stats_error,
        }

    async def flush_hit_counters(self) -> int:
        """Write the batched L1 hit counters. Call periodically and at shutdown."""
        return await self.l1.flush_hits()


def build_cache_engine(settings: Settings, db: aiosqlite.Connection) -> CacheEngine:
    """Return the cache engine. The gateway calls this once at startup."""
    return TieredCacheEngine(settings, db)
