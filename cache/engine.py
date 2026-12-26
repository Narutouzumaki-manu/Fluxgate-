"""Cache engine: exact (L1) and semantic (L2) lookups, eligibility-checked stores, eviction and
the TTL sweeper. Invalidation comes next in M1-11.

An error never breaks a request: lookups become BYPASS(CACHE_ERROR) and stores become
StoreDecision(stored=False) with CACHE_ERROR.
"""

from __future__ import annotations

import asyncio
import contextlib
import random
import time
from collections import Counter
from collections.abc import Callable
from typing import Any

import aiosqlite

from cache.eligibility import is_l2_eligible, store_ineligible_reasons
from cache.embedding import EmbeddingService, TextEmbedder
from cache.faiss_index import FaissIndexes
from cache.keys import cache_scope_of, compat_hash, make_exact_key, semantic_query_text
from cache.l1 import L1Cache
from cache.l1_memory import L1Memory, wall_clock_ms
from cache.l2_semantic import L2Lookup, l2_bypass_reason, request_max_tokens
from cache.purge import EntryPurger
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

# The strictest shipped policy value (strict.yaml). GuardrailResult does not carry the policy's
# cache_max_risk yet, so the cache uses the conservative one for every policy.
DEFAULT_MAX_RISK = 0.15
_JITTER_SPAN = 0.2  # TTL varies by +-10%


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
        max_risk: float = DEFAULT_MAX_RISK,
        jitter: Callable[[], float] = random.random,
    ) -> None:
        self._settings = settings
        self._now_ms = now_ms
        self._max_risk = max_risk
        self._jitter = jitter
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
        self._purger = EntryPurger(
            self._store, self._vectors, self._indexes, on_removed=self.l1.forget
        )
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
        self._locks: dict[str, asyncio.Lock] = {}
        self._l2_pending: dict[str, tuple[int, int]] = {}
        self.sweep_errors = 0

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

    def _count(self, tenant_id: str, name: str, amount: int = 1) -> None:
        self._counts.setdefault(tenant_id, Counter())[name] += amount

    def _tenant_lock(self, tenant_id: str) -> asyncio.Lock:
        return self._locks.setdefault(tenant_id, asyncio.Lock())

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
        """The compat fingerprint. Lookup and store must both use this one function."""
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
        count, _ = self._l2_pending.get(hit.entry.entry_id, (0, 0))
        self._l2_pending[hit.entry.entry_id] = (count + 1, self._now_ms())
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
        """Save an entry (L1 + SQLite) and its embedding. maybe_store calls this only AFTER the
        eligibility and poisoning checks. The text is embedded first, so a model failure writes
        nothing. Returns the stored entry id."""
        if entry.semantic_query is None:
            raise ValueError("a semantic entry needs semantic_query")
        vector = await self._embedder.embed(entry.semantic_query)
        entry_id = await self.l1.store(entry)
        await self._vectors.put(entry_id, entry.tenant_id, vector)
        return entry_id

    def _ttl_ms(self, requested_s: int | None) -> int:
        s = self._settings
        seconds = (
            requested_s if requested_s is not None and requested_s > 0 else s.cache_default_ttl_s
        )
        factor = (1.0 - _JITTER_SPAN / 2) + _JITTER_SPAN * self._jitter()
        return min(int(seconds * 1000 * factor), s.cache_max_ttl_s * 1000)

    async def _make_room(self, tenant_id: str) -> int:
        """At the tenant cap, drop its least recently used entries plus 1% headroom."""
        cap = self._settings.cache_max_entries_per_tenant
        count = await self._store.count(tenant_id)
        if count < cap:
            return 0
        headroom = max(1, cap // 100)
        victims = await self._store.oldest(tenant_id, count - cap + 1 + headroom)
        return await self._purger.purge(tenant_id, [v.entry_id for v in victims])

    async def _write(self, req: CacheStoreRequest) -> str:
        sanitized, inbound = req.sanitized_request, req.guardrail_inbound
        evicted = await self._make_room(req.tenant_id)
        self._count(req.tenant_id, "evictions", evicted)
        text = (
            semantic_query_text(sanitized, inbound.sanitized_semantic_query)
            if is_l2_eligible(req, max_temperature=self._settings.l2_max_temperature)
            else None
        )
        l2 = text is not None
        compat = (
            self.compat_for(sanitized, req.tenant_id, inbound.policy_version, req.keys.cache_scope)
            if l2
            else ""
        )
        usage = req.usage or req.response.usage
        now = self._now_ms()
        entry = NewEntry(
            entry_id=new_ulid(),
            tenant_id=req.tenant_id,
            exact_key=req.keys.exact_key,
            compat_hash=compat,
            policy_version=inbound.policy_version,
            model_requested=sanitized.model,
            model_served=req.model_served,
            response=req.response,
            created_at=now,
            expires_at=now + self._ttl_ms(req.ttl_seconds),
            cache_scope=req.keys.cache_scope or "",
            provider_id=None,  # a foreign key to providers; the dashboard reads request_logs
            semantic_query=text,
            prompt_tokens=usage.prompt_tokens if usage else 0,
            completion_tokens=usage.completion_tokens if usage else 0,
            finish_reason="stop",  # eligibility guarantees it
            l2_eligible=l2,
            risk_score=inbound.risk_score,
            streamed=req.streamed,
        )
        if l2:
            return await self.store_semantic_entry(entry)
        return await self.l1.store(entry)

    async def maybe_store(self, req: CacheStoreRequest) -> StoreDecision:
        started = time.perf_counter()
        if not self._settings.cache_enabled:
            return StoreDecision(
                stored=False,
                ineligible_reasons=[CacheBypassReason.CACHE_DISABLED],
                latency_ms=_ms_since(started),
            )
        reasons = store_ineligible_reasons(
            req, max_risk=self._max_risk, max_response_bytes=self._settings.max_response_bytes
        )
        if reasons:
            self._count(req.tenant_id, "store_refused")
            return StoreDecision(
                stored=False, ineligible_reasons=reasons, latency_ms=_ms_since(started)
            )
        try:
            async with self._tenant_lock(req.tenant_id):
                entry_id = await self._write(req)
        except Exception:
            # Fail open: a cache problem must never fail the request that already succeeded.
            self._count(req.tenant_id, "errors")
            return StoreDecision(
                stored=False,
                ineligible_reasons=[CacheBypassReason.CACHE_ERROR],
                latency_ms=_ms_since(started),
            )
        self._count(req.tenant_id, "stores")
        return StoreDecision(stored=True, entry_id=entry_id, latency_ms=_ms_since(started))

    async def sweep_once(self, limit: int = 500) -> int:
        """Remove entries whose TTL has passed (rows, vectors, FAISS ids). Returns the count."""
        refs = await self._store.expired(self._now_ms(), limit)
        by_tenant: dict[str, list[str]] = {}
        for ref in refs:
            by_tenant.setdefault(ref.tenant_id, []).append(ref.entry_id)
        removed = 0
        for tenant_id, entry_ids in by_tenant.items():
            async with self._tenant_lock(tenant_id):
                gone = await self._purger.purge(tenant_id, entry_ids)
            self._count(tenant_id, "expired", gone)
            removed += gone
        return removed

    async def run_sweeper(self, stop: asyncio.Event, *, interval_s: float = 60.0) -> None:
        """Sweep until `stop` is set. The gateway starts this as a background task."""
        while not stop.is_set():
            try:
                await self.sweep_once()
            except Exception:
                self.sweep_errors += 1  # e.g. database locked: try again next round
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=interval_s)

    async def invalidate(
        self,
        tenant_id: str,
        *,
        entry_id: str | None = None,
        model: str | None = None,
        all_entries: bool = False,
    ) -> int:
        """Remove entries by id, by model, or all of the tenant's. Returns how many went.
        Errors propagate: an admin action must not fail silently."""
        async with self._tenant_lock(tenant_id):
            if all_entries:
                ids = await self._store.entry_ids(tenant_id)
            else:
                ids = [] if entry_id is None else [entry_id]
                if model is not None:
                    ids.extend(await self._store.entry_ids(tenant_id, model))
            removed = await self._purger.purge(tenant_id, list(dict.fromkeys(ids)))
            if all_entries:
                self.l1.forget_tenant(tenant_id)
        self._count(tenant_id, "invalidated", removed)
        return removed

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
            "stores": counts["stores"],
            "store_refused": counts["store_refused"],
            "evictions": counts["evictions"],
            "expired": counts["expired"],
            "invalidated": counts["invalidated"],
            "errors": counts["errors"],
            "integrity_failures": counts["integrity_failures"],
            "stats_error": stats_error,
        }

    async def flush_hit_counters(self) -> int:
        """Write the batched L1 and L2 hit counters. Call periodically and at shutdown."""
        pending, self._l2_pending = self._l2_pending, {}
        if pending:
            await self._store.add_hits_l2(pending)
        return await self.l1.flush_hits() + sum(count for count, _ in pending.values())


def build_cache_engine(settings: Settings, db: aiosqlite.Connection) -> CacheEngine:
    """Return the cache engine. The gateway calls this once at startup."""
    return TieredCacheEngine(settings, db)
