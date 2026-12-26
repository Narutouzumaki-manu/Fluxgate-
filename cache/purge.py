"""Remove cache entries from SQLite, FAISS and the L1 memory together."""

from __future__ import annotations

from collections.abc import Callable, Sequence

from cache.faiss_index import FaissIndexes
from cache.store import CacheStore
from cache.vectors import VectorStore


class EntryPurger:
    """Callers hold the tenant lock. A stale FAISS id left by a race is harmless: the lookup
    finds no row for it and skips it. `on_removed(tenant_id, exact_key)` runs after the rows
    are gone, so the caller can drop in-memory copies."""

    def __init__(
        self,
        store: CacheStore,
        vectors: VectorStore,
        indexes: FaissIndexes,
        on_removed: Callable[[str, str], None] = lambda _tenant, _key: None,
    ) -> None:
        self._store = store
        self._vectors = vectors
        self._indexes = indexes
        self._on_removed = on_removed

    async def purge(self, tenant_id: str, entry_ids: Sequence[str]) -> int:
        """Delete the tenant's entries and their vectors; returns how many entries went."""
        if not entry_ids:
            return 0
        keys = await self._store.exact_keys(tenant_id, entry_ids)
        vec_ids = await self._vectors.vec_ids_for(tenant_id, entry_ids)
        removed = await self._store.delete_ids(tenant_id, entry_ids)
        if vec_ids:
            await self._indexes.remove(tenant_id, list(vec_ids.values()))
        for exact_key in keys.values():
            self._on_removed(tenant_id, exact_key)
        return removed
