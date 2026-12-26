"""SQLite storage for cache entries (M1-9 step 4): the durable side of L1.

A response is stored as JSON with its SHA-256; every load verifies it, and a failed check
deletes the row. No prompt is stored here, only the (already scanned) response and metadata.
Writes commit one at a time; batching belongs to M1-11.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

import aiosqlite
import orjson

from shared.contracts.openai_models import ChatCompletionResponse

ENTRY_COLUMNS = (
    "id",
    "tenant_id",
    "cache_scope",
    "exact_key",
    "compat_hash",
    "policy_version",
    "model_requested",
    "model_served",
    "provider_id",
    "semantic_query",
    "response_json",
    "response_sha256",
    "response_bytes",
    "prompt_tokens",
    "completion_tokens",
    "usage_estimated",
    "finish_reason",
    "l2_eligible",
    "risk_score",
    "streamed",
    "created_at",
    "expires_at",
)
_KEPT_ON_CONFLICT = frozenset({"id", "tenant_id", "exact_key"})  # the row keeps its id
_INSERT_SQL = (
    f"INSERT INTO cache_entries ({', '.join(ENTRY_COLUMNS)}) "  # noqa: S608
    f"VALUES ({', '.join('?' * len(ENTRY_COLUMNS))}) "
    "ON CONFLICT (tenant_id, exact_key) DO UPDATE SET "
    + ", ".join(f"{c} = excluded.{c}" for c in ENTRY_COLUMNS if c not in _KEPT_ON_CONFLICT)
    + ", last_hit_at = NULL, hit_count_l1 = 0, hit_count_l2 = 0"
)


@dataclass(frozen=True, slots=True)
class NewEntry:
    entry_id: str
    tenant_id: str
    exact_key: str
    compat_hash: str  # "" for an L1-only entry
    policy_version: str
    model_requested: str
    model_served: str
    response: ChatCompletionResponse  # scanned and clean; never restored
    created_at: int  # unix ms
    expires_at: int  # unix ms
    cache_scope: str = ""
    provider_id: str | None = None
    semantic_query: str | None = None
    prompt_tokens: int = 0
    completion_tokens: int = 0
    usage_estimated: bool = False
    finish_reason: str = "stop"
    l2_eligible: bool = False
    risk_score: float = 0.0
    streamed: bool = False


@dataclass(frozen=True, slots=True)
class Stored:
    entry_id: str  # the row's id (kept when an existing entry is replaced)
    response_bytes: int


@dataclass(frozen=True, slots=True)
class StoredEntry:
    entry_id: str
    response: ChatCompletionResponse
    response_bytes: int
    created_at: int
    expires_at: int
    prompt_tokens: int
    completion_tokens: int
    usage_estimated: bool
    model_served: str
    finish_reason: str


@dataclass(frozen=True, slots=True)
class EntryRef:
    entry_id: str
    tenant_id: str
    exact_key: str


@dataclass(frozen=True, slots=True)
class LoadResult:
    entry: StoredEntry | None
    integrity_failed: bool = False


def _serialize(response: ChatCompletionResponse) -> tuple[str, str, int]:
    raw = orjson.dumps(response.model_dump(mode="json"), option=orjson.OPT_SORT_KEYS)
    return raw.decode("utf-8"), hashlib.sha256(raw).hexdigest(), len(raw)


class CacheStore:
    def __init__(self, conn: aiosqlite.Connection) -> None:
        self._conn = conn

    async def put(self, entry: NewEntry) -> Stored:
        """Insert or replace by (tenant, exact_key). Replacing resets the hit counters."""
        text, digest, size = _serialize(entry.response)
        values = (
            entry.entry_id,
            entry.tenant_id,
            entry.cache_scope,
            entry.exact_key,
            entry.compat_hash,
            entry.policy_version,
            entry.model_requested,
            entry.model_served,
            entry.provider_id,
            entry.semantic_query,
            text,
            digest,
            size,
            entry.prompt_tokens,
            entry.completion_tokens,
            int(entry.usage_estimated),
            entry.finish_reason,
            int(entry.l2_eligible),
            entry.risk_score,
            int(entry.streamed),
            entry.created_at,
            entry.expires_at,
        )
        await self._conn.execute(_INSERT_SQL, values)
        cursor = await self._conn.execute(
            "SELECT id FROM cache_entries WHERE tenant_id = ? AND exact_key = ?",
            (entry.tenant_id, entry.exact_key),
        )
        row = await cursor.fetchone()
        await cursor.close()
        await self._conn.commit()
        if row is None:
            raise RuntimeError("cache entry missing after insert")
        return Stored(str(row[0]), size)

    async def get_exact(self, tenant_id: str, exact_key: str, now_ms: int) -> LoadResult:
        """An unexpired entry whose response passes the integrity check, else nothing."""
        cursor = await self._conn.execute(
            "SELECT id, response_json, response_sha256, response_bytes, created_at, expires_at, "
            "prompt_tokens, completion_tokens, usage_estimated, model_served, finish_reason "
            "FROM cache_entries WHERE tenant_id = ? AND exact_key = ? AND expires_at > ?",
            (tenant_id, exact_key, now_ms),
        )
        row = await cursor.fetchone()
        await cursor.close()
        if row is None:
            return LoadResult(None)
        (
            entry_id,
            text,
            digest,
            size,
            created,
            expires,
            prompt,
            completion,
            estimated,
            model,
            finish,
        ) = row
        raw = str(text).encode("utf-8")
        response: ChatCompletionResponse | None = None
        if hashlib.sha256(raw).hexdigest() == digest:
            try:
                response = ChatCompletionResponse.model_validate(orjson.loads(raw))
            except ValueError:
                response = None
        if response is None:
            await self._conn.execute(
                "DELETE FROM cache_entries WHERE tenant_id = ? AND exact_key = ?",
                (tenant_id, exact_key),
            )
            await self._conn.commit()
            return LoadResult(None, integrity_failed=True)
        return LoadResult(
            StoredEntry(
                entry_id=str(entry_id),
                response=response,
                response_bytes=int(size),
                created_at=int(created),
                expires_at=int(expires),
                prompt_tokens=int(prompt),
                completion_tokens=int(completion),
                usage_estimated=bool(estimated),
                model_served=str(model),
                finish_reason=str(finish),
            )
        )

    async def add_hits_l1(self, hits: Mapping[str, tuple[int, int]]) -> None:
        """Add batched L1 hits: entry id -> (hits to add, last hit time in unix ms)."""
        rows = [(count, last, entry_id) for entry_id, (count, last) in hits.items()]
        await self._conn.executemany(
            "UPDATE cache_entries SET hit_count_l1 = hit_count_l1 + ?, last_hit_at = ? "
            "WHERE id = ?",
            rows,
        )
        await self._conn.commit()

    async def delete(self, tenant_id: str, exact_key: str) -> bool:
        cursor = await self._conn.execute(
            "DELETE FROM cache_entries WHERE tenant_id = ? AND exact_key = ?",
            (tenant_id, exact_key),
        )
        deleted = bool(cursor.rowcount > 0)
        await cursor.close()
        await self._conn.commit()
        return deleted

    async def count(self, tenant_id: str) -> int:
        cursor = await self._conn.execute(
            "SELECT COUNT(*) FROM cache_entries WHERE tenant_id = ?", (tenant_id,)
        )
        row = await cursor.fetchone()
        await cursor.close()
        return 0 if row is None else int(row[0])

    async def _refs(self, sql: str, params: tuple[object, ...]) -> list[EntryRef]:
        cursor = await self._conn.execute(sql, params)
        rows = await cursor.fetchall()
        await cursor.close()
        return [EntryRef(str(r[0]), str(r[1]), str(r[2])) for r in rows]

    async def expired(self, now_ms: int, limit: int) -> list[EntryRef]:
        """Entries whose TTL has passed, earliest first (all tenants)."""
        return await self._refs(
            "SELECT id, tenant_id, exact_key FROM cache_entries WHERE expires_at <= ? "
            "ORDER BY expires_at, id LIMIT ?",
            (now_ms, limit),
        )

    async def oldest(self, tenant_id: str, limit: int) -> list[EntryRef]:
        """The tenant's least recently used entries (last hit, else creation time)."""
        return await self._refs(
            "SELECT id, tenant_id, exact_key FROM cache_entries WHERE tenant_id = ? "
            "ORDER BY COALESCE(last_hit_at, created_at), created_at, id LIMIT ?",
            (tenant_id, limit),
        )

    async def delete_ids(self, tenant_id: str, entry_ids: Sequence[str]) -> int:
        """Delete this tenant's entries by id (vector rows follow by cascade)."""
        deleted = 0
        for start in range(0, len(entry_ids), 500):
            chunk = entry_ids[start : start + 500]
            marks = ",".join("?" * len(chunk))
            cursor = await self._conn.execute(
                f"DELETE FROM cache_entries WHERE tenant_id = ? AND id IN ({marks})",  # noqa: S608
                (tenant_id, *chunk),
            )
            deleted += max(cursor.rowcount, 0)
            await cursor.close()
        await self._conn.commit()
        return deleted

    async def add_hits_l2(self, hits: Mapping[str, tuple[int, int]]) -> None:
        """Add batched L2 hits: entry id -> (hits to add, last hit time in unix ms)."""
        rows = [(count, last, entry_id) for entry_id, (count, last) in hits.items()]
        await self._conn.executemany(
            "UPDATE cache_entries SET hit_count_l2 = hit_count_l2 + ?, last_hit_at = ? "
            "WHERE id = ?",
            rows,
        )
        await self._conn.commit()

    async def exact_keys(self, tenant_id: str, entry_ids: Sequence[str]) -> dict[str, str]:
        """entry id -> exact_key for this tenant's entries."""
        found: dict[str, str] = {}
        for start in range(0, len(entry_ids), 500):
            chunk = entry_ids[start : start + 500]
            marks = ",".join("?" * len(chunk))
            cursor = await self._conn.execute(
                "SELECT id, exact_key FROM cache_entries "  # noqa: S608
                f"WHERE tenant_id = ? AND id IN ({marks})",
                (tenant_id, *chunk),
            )
            rows = await cursor.fetchall()
            await cursor.close()
            found.update({str(r[0]): str(r[1]) for r in rows})
        return found

    async def entry_ids(self, tenant_id: str, model: str | None = None) -> list[str]:
        """All of a tenant's entry ids, or only those requested or served with `model`."""
        params: tuple[str, ...]
        if model is None:
            sql, params = "SELECT id FROM cache_entries WHERE tenant_id = ?", (tenant_id,)
        else:
            sql = (
                "SELECT id FROM cache_entries WHERE tenant_id = ? "
                "AND (model_requested = ? OR model_served = ?)"
            )
            params = (tenant_id, model, model)
        cursor = await self._conn.execute(sql, params)
        rows = await cursor.fetchall()
        await cursor.close()
        return [str(r[0]) for r in rows]
