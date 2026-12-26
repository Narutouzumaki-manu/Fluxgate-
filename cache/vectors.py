"""Vector persistence and lazy per-tenant rebuild for the L2 cache (TRD A7.4, migration 0002)."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass

import aiosqlite
import numpy as np

from cache.embedding import EMBED_DIM, Vector
from cache.faiss_index import FaissIndexes

BATCH_SIZE = 5000
_NORM_TOLERANCE = 1e-3
_FLOAT_BYTES = 4

_UPSERT_SQL = (
    "INSERT INTO cache_vectors (entry_id, tenant_id, dim, model_name, embedding) "
    "VALUES (?, ?, ?, ?, ?) ON CONFLICT (entry_id) DO UPDATE SET "
    "dim = excluded.dim, model_name = excluded.model_name, embedding = excluded.embedding"
)
_LOAD_SQL = (
    "SELECT v.vec_id, v.dim, v.model_name, v.embedding, e.tenant_id "
    "FROM cache_vectors v JOIN cache_entries e ON e.id = v.entry_id "
    "WHERE v.tenant_id = ? AND v.vec_id > ? ORDER BY v.vec_id LIMIT ?"
)
_CANDIDATE_SQL = (
    "SELECT v.vec_id, e.id, e.tenant_id, e.exact_key, e.compat_hash, e.semantic_query, "
    "e.l2_eligible, e.expires_at, e.completion_tokens "
    "FROM cache_vectors v JOIN cache_entries e ON e.id = v.entry_id "
    "WHERE v.vec_id IN ({marks})"
)


@dataclass(frozen=True, slots=True)
class LoadStats:
    loaded: int
    discarded: int
    already_loaded: bool = False


@dataclass(frozen=True, slots=True)
class Candidate:
    """Entry metadata for one FAISS hit (no response body; that is loaded for the winner only)."""

    vec_id: int
    entry_id: str
    tenant_id: str
    exact_key: str
    compat_hash: str
    semantic_query: str | None
    l2_eligible: bool
    expires_at: int
    completion_tokens: int


class VectorStore:
    def __init__(
        self,
        conn: aiosqlite.Connection,
        indexes: FaissIndexes,
        *,
        model_name: str,
        dim: int = EMBED_DIM,
        batch_size: int = BATCH_SIZE,
    ) -> None:
        self._conn = conn
        self._indexes = indexes
        self._model_name = model_name
        self._dim = dim
        self._batch_size = batch_size
        self._locks: dict[str, asyncio.Lock] = {}

    def _lock(self, tenant_id: str) -> asyncio.Lock:
        return self._locks.setdefault(tenant_id, asyncio.Lock())

    def _to_blob(self, vector: Vector) -> bytes:
        arr = np.ascontiguousarray(vector, dtype="<f4")
        if arr.shape != (self._dim,):
            raise ValueError(f"expected a vector of shape ({self._dim},)")
        if not bool(np.all(np.isfinite(arr))):
            raise ValueError("vector contains NaN or infinity")
        return arr.tobytes()

    def _decode(
        self, dim: int, model: str, blob: bytes, entry_tenant: str, tenant_id: str
    ) -> Vector | None:
        """The vector, or None when the row must not be trusted."""
        if dim != self._dim or model != self._model_name or entry_tenant != tenant_id:
            return None
        if len(blob) != self._dim * _FLOAT_BYTES:
            return None
        vec = np.frombuffer(blob, dtype="<f4").astype(np.float32)
        if not bool(np.all(np.isfinite(vec))):
            return None
        if abs(float(np.linalg.norm(vec)) - 1.0) > _NORM_TOLERANCE:
            return None
        return vec

    async def put(self, entry_id: str, tenant_id: str, vector: Vector) -> int:
        """Save (or replace) the vector of an entry; returns its vec_id."""
        blob = self._to_blob(vector)
        async with self._lock(tenant_id):
            cursor = await self._conn.execute(
                "SELECT tenant_id FROM cache_entries WHERE id = ?", (entry_id,)
            )
            owners = list(await cursor.fetchall())
            await cursor.close()
            if not owners or owners[0][0] != tenant_id:
                raise ValueError("vector tenant does not match its cache entry")
            await self._conn.execute(
                _UPSERT_SQL, (entry_id, tenant_id, self._dim, self._model_name, blob)
            )
            cursor = await self._conn.execute(
                "SELECT vec_id FROM cache_vectors WHERE entry_id = ?", (entry_id,)
            )
            rows = list(await cursor.fetchall())
            await cursor.close()
            await self._conn.commit()
            vec_id = int(rows[0][0])
            if await self._indexes.is_loaded(tenant_id):
                await self._indexes.replace(tenant_id, vec_id, vector)
            return vec_id

    async def load_tenant(self, tenant_id: str) -> LoadStats:
        """Build the tenant's FAISS index from SQLite once; later calls do nothing."""
        async with self._lock(tenant_id):
            if await self._indexes.is_loaded(tenant_id):
                return LoadStats(0, 0, already_loaded=True)
            loaded = discarded = last_id = 0
            while True:
                cursor = await self._conn.execute(_LOAD_SQL, (tenant_id, last_id, self._batch_size))
                rows = list(await cursor.fetchall())
                await cursor.close()
                if not rows:
                    break
                ids: list[int] = []
                vectors: list[Vector] = []
                bad: list[tuple[int]] = []
                for row in rows:
                    vec_id = int(row[0])
                    last_id = vec_id
                    vec = self._decode(
                        int(row[1]), str(row[2]), bytes(row[3]), str(row[4]), tenant_id
                    )
                    if vec is None:
                        bad.append((vec_id,))
                    else:
                        ids.append(vec_id)
                        vectors.append(vec)
                if bad:
                    await self._conn.executemany("DELETE FROM cache_vectors WHERE vec_id = ?", bad)
                    await self._conn.commit()
                if ids:
                    await self._indexes.add_many(tenant_id, ids, np.stack(vectors))
                loaded += len(ids)
                discarded += len(bad)
            await self._indexes.ensure_tenant(tenant_id)
            return LoadStats(loaded, discarded)

    async def candidates(self, vec_ids: Sequence[int]) -> dict[int, Candidate]:
        if not vec_ids:
            return {}
        sql = _CANDIDATE_SQL.format(marks=",".join("?" * len(vec_ids)))
        cursor = await self._conn.execute(sql, tuple(vec_ids))
        rows = await cursor.fetchall()
        await cursor.close()
        out: dict[int, Candidate] = {}
        for r in rows:
            out[int(r[0])] = Candidate(
                vec_id=int(r[0]),
                entry_id=str(r[1]),
                tenant_id=str(r[2]),
                exact_key=str(r[3]),
                compat_hash=str(r[4]),
                semantic_query=None if r[5] is None else str(r[5]),
                l2_eligible=bool(r[6]),
                expires_at=int(r[7]),
                completion_tokens=int(r[8]),
            )
        return out

    async def vec_ids_for(self, tenant_id: str, entry_ids: Sequence[str]) -> dict[str, int]:
        """entry id -> vec_id for this tenant's entries that have a vector."""
        found: dict[str, int] = {}
        for start in range(0, len(entry_ids), 500):
            chunk = entry_ids[start : start + 500]
            marks = ",".join("?" * len(chunk))
            cursor = await self._conn.execute(
                "SELECT entry_id, vec_id FROM cache_vectors "  # noqa: S608
                f"WHERE tenant_id = ? AND entry_id IN ({marks})",
                (tenant_id, *chunk),
            )
            rows = await cursor.fetchall()
            await cursor.close()
            found.update({str(r[0]): int(r[1]) for r in rows})
        return found
