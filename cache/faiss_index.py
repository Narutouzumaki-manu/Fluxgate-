"""Per-tenant in-memory FAISS indexes for the L2 semantic cache (ADR-06, TRD A7.4)."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import Any, TypeVar

import faiss
import numpy as np
from numpy.typing import NDArray

from cache.embedding import EMBED_DIM

T = TypeVar("T")


class FaissIndexes:
    """All FAISS work runs on ONE thread; `_indexes` is only touched there."""

    def __init__(self, dim: int = EMBED_DIM) -> None:
        self.dim = dim
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix="faiss")
        self._indexes: dict[str, Any] = {}

    def close(self) -> None:
        self._pool.shutdown(wait=True)

    async def _run(self, fn: Callable[..., T], *args: Any) -> T:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(self._pool, fn, *args)

    # ---- validation (caller thread, no FAISS) -------------------------------
    def _matrix(self, vectors: Any) -> NDArray[np.float32]:
        matrix = np.ascontiguousarray(vectors, dtype=np.float32)
        if matrix.ndim != 2 or matrix.shape[1] != self.dim:
            raise ValueError(f"expected vectors of shape (n, {self.dim})")
        if not bool(np.all(np.isfinite(matrix))):
            raise ValueError("vectors contain NaN or infinity")
        return matrix

    def _row(self, vector: Any) -> NDArray[np.float32]:
        return self._matrix(np.ascontiguousarray(vector, dtype=np.float32).reshape(1, -1))

    # ---- work done on the FAISS thread --------------------------------------
    def _index_for(self, tenant_id: str) -> Any:
        index = self._indexes.get(tenant_id)
        if index is None:
            index = faiss.IndexIDMap2(faiss.IndexFlatIP(self.dim))
            self._indexes[tenant_id] = index
        return index

    def _add(self, tenant_id: str, ids: NDArray[np.int64], matrix: NDArray[np.float32]) -> None:
        self._index_for(tenant_id).add_with_ids(matrix, ids)

    def _replace(self, tenant_id: str, ids: NDArray[np.int64], row: NDArray[np.float32]) -> None:
        index = self._index_for(tenant_id)
        index.remove_ids(ids)
        index.add_with_ids(row, ids)

    def _remove(self, tenant_id: str, ids: NDArray[np.int64]) -> int:
        index = self._indexes.get(tenant_id)
        if index is None:
            return 0
        return int(index.remove_ids(ids))

    def _search(self, tenant_id: str, row: NDArray[np.float32], k: int) -> list[tuple[int, float]]:
        index = self._indexes.get(tenant_id)
        if index is None or index.ntotal == 0:
            return []
        scores, ids = index.search(row, min(k, int(index.ntotal)))
        return [(int(i), float(s)) for i, s in zip(ids[0], scores[0], strict=True) if i != -1]

    def _count(self, tenant_id: str) -> int:
        index = self._indexes.get(tenant_id)
        return 0 if index is None else int(index.ntotal)

    def _is_loaded(self, tenant_id: str) -> bool:
        return tenant_id in self._indexes

    def _drop(self, tenant_id: str) -> None:
        self._indexes.pop(tenant_id, None)

    # ---- public API ----------------------------------------------------------
    async def add_many(self, tenant_id: str, ids: Sequence[int], vectors: Any) -> None:
        matrix = self._matrix(vectors)
        if matrix.shape[0] != len(ids):
            raise ValueError("ids and vectors must have the same length")
        if not ids:
            return
        await self._run(self._add, tenant_id, np.asarray(ids, dtype=np.int64), matrix)

    async def add(self, tenant_id: str, vec_id: int, vector: Any) -> None:
        await self.add_many(tenant_id, [vec_id], self._row(vector))

    async def replace(self, tenant_id: str, vec_id: int, vector: Any) -> None:
        """Remove-then-add as ONE job on the FAISS thread (no search can see the gap)."""
        row = self._row(vector)
        await self._run(self._replace, tenant_id, np.asarray([vec_id], dtype=np.int64), row)

    async def remove(self, tenant_id: str, ids: Sequence[int]) -> int:
        if not ids:
            return 0
        return await self._run(self._remove, tenant_id, np.asarray(ids, dtype=np.int64))

    async def search(self, tenant_id: str, vector: Any, k: int) -> list[tuple[int, float]]:
        if k < 1:
            raise ValueError("k must be at least 1")
        return await self._run(self._search, tenant_id, self._row(vector), k)

    async def count(self, tenant_id: str) -> int:
        return await self._run(self._count, tenant_id)

    async def is_loaded(self, tenant_id: str) -> bool:
        return await self._run(self._is_loaded, tenant_id)

    async def ensure_tenant(self, tenant_id: str) -> None:
        """Mark a tenant loaded even if it has zero vectors (used after a rebuild)."""
        await self._run(self._index_for, tenant_id)

    async def drop_tenant(self, tenant_id: str) -> None:
        await self._run(self._drop, tenant_id)
