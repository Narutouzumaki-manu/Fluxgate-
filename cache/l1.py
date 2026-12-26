"""L1 cache: memory first, then SQLite, with batched hit counters (M1-9 step 5).

Memory hits never touch the database. A miss in memory loads from SQLite (integrity-checked),
then promotes the entry to memory. Hit counters are kept in memory and written by
flush_hits(); a failed flush loses those counts (they are informational).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from cache.l1_memory import L1Entry, L1Memory, wall_clock_ms
from cache.store import CacheStore, NewEntry
from shared.contracts.openai_models import ChatCompletionResponse


@dataclass(frozen=True, slots=True)
class L1Hit:
    entry_id: str
    response: ChatCompletionResponse  # a private copy: the caller may change it freely
    age_seconds: int
    ttl_remaining_seconds: int
    source: Literal["memory", "sqlite"]


@dataclass(frozen=True, slots=True)
class L1Lookup:
    hit: L1Hit | None
    integrity_failed: bool = False  # the caller should raise an audit event


class L1Cache:
    def __init__(
        self,
        store: CacheStore,
        memory: L1Memory,
        *,
        now_ms: Callable[[], int] = wall_clock_ms,
    ) -> None:
        self._store = store
        self._memory = memory
        self._now_ms = now_ms
        self._pending: dict[str, tuple[int, int]] = {}

    def _hit(self, entry: L1Entry, source: Literal["memory", "sqlite"], now: int) -> L1Hit:
        count, _ = self._pending.get(entry.entry_id, (0, 0))
        self._pending[entry.entry_id] = (count + 1, now)
        return L1Hit(
            entry_id=entry.entry_id,
            response=entry.response.model_copy(deep=True),
            age_seconds=max(0, (now - entry.created_at) // 1000),
            ttl_remaining_seconds=max(0, (entry.expires_at - now) // 1000),
            source=source,
        )

    async def lookup(self, tenant_id: str, exact_key: str) -> L1Lookup:
        now = self._now_ms()
        entry = self._memory.get(tenant_id, exact_key)
        if entry is not None:
            return L1Lookup(self._hit(entry, "memory", now))
        loaded = await self._store.get_exact(tenant_id, exact_key, now)
        if loaded.entry is None:
            return L1Lookup(None, loaded.integrity_failed)
        promoted = L1Entry(
            loaded.entry.entry_id,
            loaded.entry.response,
            loaded.entry.response_bytes,
            loaded.entry.created_at,
            loaded.entry.expires_at,
        )
        self._memory.put(tenant_id, exact_key, promoted)
        return L1Lookup(self._hit(promoted, "sqlite", now))

    async def store(self, entry: NewEntry) -> str:
        """Persist and cache an entry. Returns the stored entry id."""
        stored = await self._store.put(entry)
        self._memory.put(
            entry.tenant_id,
            entry.exact_key,
            L1Entry(
                stored.entry_id,
                entry.response.model_copy(deep=True),  # later changes by the caller do not leak in
                stored.response_bytes,
                entry.created_at,
                entry.expires_at,
            ),
        )
        return stored.entry_id

    async def flush_hits(self) -> int:
        """Write the batched hit counters. Returns how many hits were written."""
        if not self._pending:
            return 0
        batch, self._pending = self._pending, {}
        await self._store.add_hits_l1(batch)
        return sum(count for count, _ in batch.values())

    def forget(self, tenant_id: str, exact_key: str) -> None:
        """Drop the in-memory copy (the SQLite row is the caller's business)."""
        self._memory.delete(tenant_id, exact_key)

    def forget_tenant(self, tenant_id: str) -> int:
        """Drop every in-memory copy of a tenant; returns how many."""
        return self._memory.clear_tenant(tenant_id)
