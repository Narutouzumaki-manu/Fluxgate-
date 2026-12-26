from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import aiosqlite
import pytest

from cache.store import CacheStore, EntryRef
from tests.unit.cache.db_helpers import open_migrated_db
from tests.unit.cache.l2_helpers import fetch, put_entry

Env = tuple[aiosqlite.Connection, CacheStore]


@pytest.fixture
async def env(tmp_path: Path) -> AsyncIterator[Env]:
    conn = await open_migrated_db(tmp_path / "maint.db")
    yield conn, CacheStore(conn)
    await conn.close()


def ids(refs: list[EntryRef]) -> list[str]:
    return [r.entry_id for r in refs]


async def test_expired_lists_only_due_entries_earliest_first(env: Env) -> None:
    _, store = env
    await put_entry(store, "a", "t1", expires_at=300)
    await put_entry(store, "b", "t1", expires_at=100)
    await put_entry(store, "c", "t2", expires_at=200)
    await put_entry(store, "d", "t1")  # far future
    refs = await store.expired(250, 10)
    assert [(r.entry_id, r.tenant_id, r.exact_key) for r in refs] == [
        ("b", "t1", "key-t1-b"),
        ("c", "t2", "key-t2-c"),
    ]
    assert ids(await store.expired(250, 1)) == ["b"]
    assert await store.expired(50, 10) == []


async def test_oldest_uses_last_hit_before_creation_time(env: Env) -> None:
    _, store = env
    await put_entry(store, "e1", "t1", created_at=10)
    await put_entry(store, "e2", "t1", created_at=20)
    await put_entry(store, "e3", "t1", created_at=30)
    await put_entry(store, "x", "t2", created_at=1)
    assert ids(await store.oldest("t1", 2)) == ["e1", "e2"]
    await store.add_hits_l1({"e1": (1, 100)})  # a recent hit makes e1 the newest
    assert ids(await store.oldest("t1", 3)) == ["e2", "e3", "e1"]


async def test_delete_ids_is_scoped_to_the_tenant(env: Env) -> None:
    _, store = env
    await put_entry(store, "e1", "t1")
    await put_entry(store, "e2", "t2")
    assert await store.delete_ids("t1", []) == 0
    assert await store.delete_ids("t1", ["e1", "e2", "missing"]) == 1
    assert (await store.count("t1"), await store.count("t2")) == (0, 1)


async def test_add_hits_l2_accumulates(env: Env) -> None:
    conn, store = env
    await put_entry(store, "e1", "t1")
    await store.add_hits_l2({"e1": (3, 777)})
    await store.add_hits_l2({"e1": (2, 900)})
    assert await fetch(conn, "SELECT hit_count_l2, last_hit_at FROM cache_entries") == [(5, 900)]


async def test_exact_keys_are_scoped_to_the_tenant(env) -> None:  # type: ignore[no-untyped-def]
    _, store = env
    await put_entry(store, "e1", "t1")
    await put_entry(store, "e2", "t2")
    assert await store.exact_keys("t1", []) == {}
    assert await store.exact_keys("t1", ["e1", "e2", "none"]) == {"e1": "key-t1-e1"}


async def test_entry_ids_all_or_by_model(env) -> None:  # type: ignore[no-untyped-def]
    _, store = env
    await put_entry(store, "e1", "t1", model_requested="a")
    await put_entry(store, "e2", "t1", model_served="a")
    await put_entry(store, "e3", "t1", model_requested="b", model_served="b")
    await put_entry(store, "e4", "t2", model_requested="a")
    assert sorted(await store.entry_ids("t1", "a")) == ["e1", "e2"]
    assert sorted(await store.entry_ids("t1")) == ["e1", "e2", "e3"]
    assert await store.entry_ids("t1", "zzz") == []
    assert await store.entry_ids("t2") == ["e4"]
