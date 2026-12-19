"""Tests for the SQLite cache store (M1-9 step 4). Uses the real migrated schema."""

from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import AsyncIterator
from pathlib import Path

import aiosqlite
import pytest

from cache.store import ENTRY_COLUMNS, CacheStore, NewEntry
from shared.contracts.openai_models import (
    ChatCompletionChoice,
    ChatCompletionResponse,
    ChatCompletionUsage,
    ChatMessage,
)
from tests.unit.cache.db_helpers import open_migrated_db

KEY = "k" * 64
NOW = 1_000


@pytest.fixture
async def db(tmp_path: Path) -> AsyncIterator[aiosqlite.Connection]:
    conn = await open_migrated_db(tmp_path / "cache.db")
    try:
        yield conn
    finally:
        await conn.close()


def _response(text: str = "hello") -> ChatCompletionResponse:
    message = ChatMessage(role="assistant", content=text)
    choice = ChatCompletionChoice(index=0, message=message, finish_reason="stop")
    return ChatCompletionResponse(
        id="r1",
        created=5,
        model="m",
        choices=[choice],
        usage=ChatCompletionUsage(prompt_tokens=3, completion_tokens=4, total_tokens=7),
        system_fingerprint="fp_1",
    )


def _new(
    entry_id: str = "id1",
    tenant: str = "t1",
    key: str = KEY,
    text: str = "hello",
    expires_at: int = 100_000,
    **extra: object,
) -> NewEntry:
    return NewEntry(
        entry_id=entry_id,
        tenant_id=tenant,
        exact_key=key,
        compat_hash="",
        policy_version="pv",
        model_requested="m",
        model_served="m-served",
        response=_response(text),
        created_at=500,
        expires_at=expires_at,
        **extra,  # type: ignore[arg-type]
    )


async def _row(db: aiosqlite.Connection, sql: str, *params: object) -> tuple[object, ...]:
    cursor = await db.execute(sql, params)
    row = await cursor.fetchone()
    await cursor.close()
    assert row is not None
    return tuple(row)


async def test_the_migrated_schema_has_every_column_the_store_uses(
    db: aiosqlite.Connection,
) -> None:
    cursor = await db.execute("PRAGMA table_info(cache_entries)")
    names = {row[1] for row in await cursor.fetchall()}
    await cursor.close()
    assert set(ENTRY_COLUMNS) | {"last_hit_at", "hit_count_l1", "hit_count_l2"} <= names


async def test_a_stored_entry_loads_back_equal(db: aiosqlite.Connection) -> None:
    store = CacheStore(db)
    stored = await store.put(_new(prompt_tokens=3, completion_tokens=4, usage_estimated=True))
    assert stored.entry_id == "id1"
    loaded = await store.get_exact("t1", KEY, NOW)
    assert loaded.integrity_failed is False
    entry = loaded.entry
    assert entry is not None
    assert entry.response == _response()
    assert entry.entry_id == "id1"
    assert entry.response_bytes == stored.response_bytes > 0
    assert (entry.created_at, entry.expires_at) == (500, 100_000)
    assert (entry.prompt_tokens, entry.completion_tokens, entry.usage_estimated) == (3, 4, True)
    assert (entry.model_served, entry.finish_reason) == ("m-served", "stop")


async def test_unicode_and_extra_fields_round_trip(db: aiosqlite.Connection) -> None:
    store = CacheStore(db)
    await store.put(_new(text="h\u00e9llo \u2603 \U0001f600"))
    loaded = await store.get_exact("t1", KEY, NOW)
    assert loaded.entry is not None
    assert loaded.entry.response == _response("h\u00e9llo \u2603 \U0001f600")
    assert loaded.entry.response.system_fingerprint == "fp_1"


async def test_a_missing_entry_is_a_plain_miss(db: aiosqlite.Connection) -> None:
    result = await CacheStore(db).get_exact("t1", KEY, NOW)
    assert result.entry is None
    assert result.integrity_failed is False


async def test_an_expired_entry_is_never_returned(db: aiosqlite.Connection) -> None:
    store = CacheStore(db)
    await store.put(_new(expires_at=2_000))
    assert (await store.get_exact("t1", KEY, 1_999)).entry is not None
    assert (await store.get_exact("t1", KEY, 2_000)).entry is None  # equal counts as expired
    assert await store.count("t1") == 1  # removing expired rows is the sweeper's job (M1-11)


async def test_tenants_are_separate_even_with_the_same_key(db: aiosqlite.Connection) -> None:
    store = CacheStore(db)
    await store.put(_new("a", "t1", text="one"))
    await store.put(_new("b", "t2", text="two"))
    first = (await store.get_exact("t1", KEY, NOW)).entry
    second = (await store.get_exact("t2", KEY, NOW)).entry
    assert first is not None
    assert first.response == _response("one")
    assert second is not None
    assert second.response == _response("two")
    assert await store.delete("t1", KEY) is True
    assert (await store.get_exact("t1", KEY, NOW)).entry is None
    assert (await store.get_exact("t2", KEY, NOW)).entry is not None


async def test_replacing_keeps_the_id_replaces_the_response_and_resets_hits(
    db: aiosqlite.Connection,
) -> None:
    store = CacheStore(db)
    await store.put(_new("id1", text="old"))
    await store.add_hits_l1({"id1": (5, 700)})
    stored = await store.put(_new("id2", text="new"))
    assert stored.entry_id == "id1"
    assert await store.count("t1") == 1
    loaded = (await store.get_exact("t1", KEY, NOW)).entry
    assert loaded is not None
    assert loaded.response == _response("new")
    row = await _row(db, "SELECT hit_count_l1, last_hit_at FROM cache_entries WHERE id = 'id1'")
    assert row == (0, None)


async def test_batched_hits_accumulate(db: aiosqlite.Connection) -> None:
    store = CacheStore(db)
    await store.put(_new("id1"))
    await store.put(_new("id2", key="j" * 64))
    await store.add_hits_l1({"id1": (3, 5_000), "id2": (1, 4_000)})
    await store.add_hits_l1({"id1": (3, 6_000)})
    assert await _row(
        db, "SELECT hit_count_l1, last_hit_at FROM cache_entries WHERE id = 'id1'"
    ) == (6, 6_000)
    assert await _row(
        db, "SELECT hit_count_l1, last_hit_at FROM cache_entries WHERE id = 'id2'"
    ) == (1, 4_000)


async def test_a_changed_response_fails_the_integrity_check_and_is_deleted(
    db: aiosqlite.Connection,
) -> None:
    store = CacheStore(db)
    await store.put(_new())
    await db.execute("UPDATE cache_entries SET response_json = '{\"x\": 1}'")
    await db.commit()
    result = await store.get_exact("t1", KEY, NOW)
    assert result.entry is None
    assert result.integrity_failed is True
    assert await store.count("t1") == 0


async def test_an_unreadable_response_with_a_matching_hash_is_also_rejected(
    db: aiosqlite.Connection,
) -> None:
    store = CacheStore(db)
    await store.put(_new())
    digest = hashlib.sha256(b"not json").hexdigest()
    await db.execute(
        "UPDATE cache_entries SET response_json = 'not json', response_sha256 = ?", (digest,)
    )
    await db.commit()
    result = await store.get_exact("t1", KEY, NOW)
    assert result.entry is None
    assert result.integrity_failed is True
    assert await store.count("t1") == 0


async def test_an_unknown_tenant_is_refused_by_the_database(db: aiosqlite.Connection) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        await CacheStore(db).put(_new(tenant="nobody"))


async def test_no_request_text_is_stored(db: aiosqlite.Connection) -> None:
    await CacheStore(db).put(_new(semantic_query="sanitized question"))
    row = await _row(
        db, "SELECT request_sanitized_json, semantic_query, l2_eligible FROM cache_entries"
    )
    assert row == (None, "sanitized question", 0)


async def test_count_and_delete(db: aiosqlite.Connection) -> None:
    store = CacheStore(db)
    await store.put(_new("a", key="1" * 64))
    await store.put(_new("b", key="2" * 64))
    assert await store.count("t1") == 2
    assert await store.count("t2") == 0
    assert await store.delete("t1", "1" * 64) is True
    assert await store.delete("t1", "1" * 64) is False
    assert await store.count("t1") == 1


async def test_a_row_that_vanishes_right_after_the_insert_is_reported(
    db: aiosqlite.Connection,
) -> None:
    await db.execute(
        "CREATE TRIGGER vanish AFTER INSERT ON cache_entries "
        "BEGIN DELETE FROM cache_entries WHERE id = NEW.id; END"
    )
    await db.commit()
    with pytest.raises(RuntimeError, match="missing after insert"):
        await CacheStore(db).put(_new())
