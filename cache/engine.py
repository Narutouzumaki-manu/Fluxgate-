"""Cache engine: the exact (L1) lookup is real; L2, storing and invalidation come later.

Until M1-11 adds the eligibility rules, maybe_store stores NOTHING, so tests fill the cache
through engine.l1.store(). An error never breaks a request: it becomes BYPASS(CACHE_ERROR).
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Callable
from typing import Any

import aiosqlite

from cache.keys import cache_scope_of, make_exact_key
from cache.l1 import L1Cache
from cache.l1_memory import L1Memory, wall_clock_ms
from cache.store import CacheStore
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
    ) -> None:
        self._settings = settings
        self._now_ms = now_ms
        self._store = CacheStore(db)
        memory = L1Memory(
            max_entries=settings.l1_max_entries, max_bytes=settings.l1_max_bytes, now_ms=now_ms
        )
        self.l1 = L1Cache(self._store, memory, now_ms=now_ms)
        self._counts: dict[str, Counter[str]] = {}

    def _count(self, tenant_id: str, name: str) -> None:
        self._counts.setdefault(tenant_id, Counter())[name] += 1

    def _bypass(self, tenant_id: str, reason: CacheBypassReason, started: float) -> CacheResult:
        self._count(tenant_id, "bypasses")
        return CacheResult(
            outcome=CacheOutcome.BYPASS, bypass_reason=reason, latency_ms=_ms_since(started)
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
        # L2 arrives in M1-10.
        return CacheResult(
            outcome=CacheOutcome.BYPASS, bypass_reason=CacheBypassReason.CACHE_DISABLED
        )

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
            "l2_hits": 0,
            "misses": counts["misses"],
            "bypasses": counts["bypasses"],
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
