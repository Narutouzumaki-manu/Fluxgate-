from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path

import aiosqlite
import pytest

from cache.faiss_index import FaissIndexes
from cache.purge import EntryPurger
from cache.store import CacheStore
from cache.vectors import VectorStore
from tests.unit.cache.db_helpers import open_migrated_db
from tests.unit.cache.fake_embedder import hash_vector
from tests.unit.cache.l2_helpers import MODEL, add_vectored, fetch, put_entry


@dataclass
class Env:
    conn: aiosqlite.Connection
    store: CacheStore
    indexes: FaissIndexes
    vectors: VectorStore
    purger: EntryPurger


@pytest.fixture
async def env(tmp_path: Path) -> AsyncIterator[Env]:
    conn = await open_migrated_db(tmp_path / "purge.db")
    indexes = FaissIndexes()
    store = CacheStore(conn)
    vectors = VectorStore(conn, indexes, model_name=MODEL)
    yield Env(conn, store, indexes, vectors, EntryPurger(store, vectors, indexes))
    indexes.close()
    await conn.close()


async def test_vec_ids_for_is_scoped_and_skips_entries_without_vectors(env: Env) -> None:
    v1 = await add_vectored(env.store, env.vectors, "e1", "t1", hash_vector("a"))
    await put_entry(env.store, "e2", "t1")
    v3 = await add_vectored(env.store, env.vectors, "e3", "t2", hash_vector("c"))
    assert await env.vectors.vec_ids_for("t1", []) == {}
    assert await env.vectors.vec_ids_for("t1", ["e1", "e2", "e3", "none"]) == {"e1": v1}
    assert await env.vectors.vec_ids_for("t2", ["e3"]) == {"e3": v3}


async def test_purge_removes_rows_vectors_and_index_ids(env: Env) -> None:
    await env.vectors.load_tenant("t1")
    await add_vectored(env.store, env.vectors, "e1", "t1", hash_vector("a"))
    keep = await add_vectored(env.store, env.vectors, "e2", "t1", hash_vector("b"))
    await put_entry(env.store, "e3", "t1")  # no vector
    assert await env.indexes.count("t1") == 2
    assert await env.purger.purge("t1", ["e1", "e3"]) == 2
    assert await fetch(env.conn, "SELECT id FROM cache_entries") == [("e2",)]
    assert await fetch(env.conn, "SELECT entry_id FROM cache_vectors") == [("e2",)]
    assert [i for i, _ in await env.indexes.search("t1", hash_vector("a"), 5)] == [keep]


async def test_purging_an_entry_without_a_vector_leaves_the_index_alone(env: Env) -> None:
    await env.vectors.load_tenant("t1")
    await add_vectored(env.store, env.vectors, "e1", "t1", hash_vector("a"))
    await put_entry(env.store, "e2", "t1")
    assert await env.purger.purge("t1", ["e2"]) == 1
    assert await env.indexes.count("t1") == 1


async def test_purge_of_nothing_or_of_another_tenants_ids_changes_nothing(env: Env) -> None:
    await add_vectored(env.store, env.vectors, "e1", "t1", hash_vector("a"))
    assert await env.purger.purge("t1", []) == 0
    assert await env.purger.purge("t2", ["e1"]) == 0
    assert await fetch(env.conn, "SELECT id FROM cache_entries") == [("e1",)]
    assert await fetch(env.conn, "SELECT entry_id FROM cache_vectors") == [("e1",)]


async def test_purge_reports_each_removed_exact_key_of_its_own_tenant(env: Env) -> None:
    removed: list[tuple[str, str]] = []
    purger = EntryPurger(
        env.store, env.vectors, env.indexes, on_removed=lambda t, k: removed.append((t, k))
    )
    await put_entry(env.store, "e1", "t1")
    await put_entry(env.store, "e2", "t2")
    assert await purger.purge("t1", ["e1", "e2"]) == 1
    assert removed == [("t1", "key-t1-e1")]
