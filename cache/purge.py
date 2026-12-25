"""Remove cache entries from SQLite and FAISS together (sweeper, eviction, invalidate)."""

from __future__ import annotations

from collections.abc import Sequence

from cache.faiss_index import FaissIndexes
from cache.store import CacheStore
from cache.vectors import VectorStore


class EntryPurger:
    """Callers hold the tenant lock. A stale FAISS id left by a race is harmless: the lookup
    finds no row for it and skips it."""

    def __init__(self, store: CacheStore, vectors: VectorStore, indexes: FaissIndexes) -> None:
        self._store = store
        self._vectors = vectors
        self._indexes = indexes

    async def purge(self, tenant_id: str, entry_ids: Sequence[str]) -> int:
        """Delete the tenant's entries and their vectors; returns how many entries went."""
        if not entry_ids:
            return 0
        vec_ids = await self._vectors.vec_ids_for(tenant_id, entry_ids)
        removed = await self._store.delete_ids(tenant_id, entry_ids)
        if vec_ids:
            await self._indexes.remove(tenant_id, list(vec_ids.values()))
        return removed
