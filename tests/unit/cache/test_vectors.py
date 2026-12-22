from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path

import aiosqlite
import numpy as np
import pytest

from cache.embedding import EMBED_DIM
from cache.faiss_index import FaissIndexes
from cache.store import CacheStore
from cache.vectors import VectorStore
from tests.unit.cache.db_helpers import open_migrated_db
from tests.unit.cache.fake_embedder import hash_vector
from tests.unit.cache.l2_helpers import FAR, MODEL, add_vectored, fetch, put_entry


@dataclass
class Env:
    conn: aiosqlite.Connection
    store: CacheStore
    indexes: FaissIndexes
    vectors: VectorStore

    def restart(self) -> None:
        """Simulate a process restart: new in-memory index, same database."""
        self.indexes.close()
        self.indexes = FaissIndexes()
        self.vectors = VectorStore(self.conn, self.indexes, model_name=MODEL)


@pytest.fixture
async def env(tmp_path: Path) -> AsyncIterator[Env]:
    conn = await open_migrated_db(tmp_path / "vec.db")
    indexes = FaissIndexes()
    e = Env(conn, CacheStore(conn), indexes, VectorStore(conn, indexes, model_name=MODEL))
    yield e
    e.indexes.close()
    await conn.close()


def blob(values: np.ndarray) -> bytes:
    return np.asarray(values, dtype="<f4").tobytes()


async def raw_vector_row(
    conn: aiosqlite.Connection, entry_id: str, tenant: str, dim: int, model: str, data: bytes
) -> None:
    await conn.execute(
        "INSERT INTO cache_vectors (entry_id, tenant_id, dim, model_name, embedding) "
        "VALUES (?, ?, ?, ?, ?)",
        (entry_id, tenant, dim, model, data),
    )
    await conn.commit()


async def test_put_saves_a_row_and_leaves_an_unloaded_index_alone(env: Env) -> None:
    vec_id = await add_vectored(env.store, env.vectors, "e1", "t1", hash_vector("a"))
    rows = await fetch(
        env.conn,
        "SELECT vec_id, tenant_id, dim, model_name, length(embedding) FROM cache_vectors",
    )
    assert rows == [(vec_id, "t1", EMBED_DIM, MODEL, EMBED_DIM * 4)]
    assert not await env.indexes.is_loaded("t1")


async def test_put_adds_to_a_loaded_index(env: Env) -> None:
    await env.vectors.load_tenant("t1")
    vec_id = await add_vectored(env.store, env.vectors, "e1", "t1", hash_vector("a"))
    assert (await env.indexes.search("t1", hash_vector("a"), 1))[0][0] == vec_id


async def test_putting_again_replaces_the_vector_and_keeps_the_id(env: Env) -> None:
    await env.vectors.load_tenant("t1")
    first = await add_vectored(env.store, env.vectors, "e1", "t1", hash_vector("a"))
    second = await env.vectors.put("e1", "t1", hash_vector("b"))
    assert second == first
    assert len(await fetch(env.conn, "SELECT vec_id FROM cache_vectors")) == 1
    assert await env.indexes.count("t1") == 1
    new = (await env.indexes.search("t1", hash_vector("b"), 1))[0]
    old = (await env.indexes.search("t1", hash_vector("a"), 1))[0]
    assert new[0] == first
    assert new[1] == pytest.approx(1.0, abs=1e-5)
    assert old[1] < 0.5
    env.restart()  # the replacement was saved, not only held in memory
    await env.vectors.load_tenant("t1")
    assert (await env.indexes.search("t1", hash_vector("b"), 1))[0][1] == pytest.approx(
        1.0, abs=1e-5
    )


async def test_put_rejects_bad_vectors_and_foreign_entries(env: Env) -> None:
    await put_entry(env.store, "e1", "t1")
    good = hash_vector("a")
    with pytest.raises(ValueError, match="shape"):
        await env.vectors.put("e1", "t1", np.zeros(5, dtype=np.float32))
    with pytest.raises(ValueError, match="NaN"):
        await env.vectors.put("e1", "t1", np.full(EMBED_DIM, np.nan, dtype=np.float32))
    with pytest.raises(ValueError, match="does not match"):
        await env.vectors.put("e1", "t2", good)
    with pytest.raises(ValueError, match="does not match"):
        await env.vectors.put("missing", "t1", good)
    assert await fetch(env.conn, "SELECT * FROM cache_vectors") == []


async def test_restart_rebuilds_only_the_requested_tenant(env: Env) -> None:
    ids = {n: await add_vectored(env.store, env.vectors, n, "t1", hash_vector(n)) for n in "abc"}
    await add_vectored(env.store, env.vectors, "x", "t2", hash_vector("x"))
    env.restart()
    stats = await env.vectors.load_tenant("t1")
    assert (stats.loaded, stats.discarded, stats.already_loaded) == (3, 0, False)
    assert await env.indexes.count("t1") == 3
    assert not await env.indexes.is_loaded("t2")
    assert (await env.indexes.search("t1", hash_vector("b"), 1))[0][0] == ids["b"]
    again = await env.vectors.load_tenant("t1")
    assert again.already_loaded
    assert await env.indexes.count("t1") == 3


async def test_load_works_in_several_batches(env: Env) -> None:
    for i in range(5):
        await add_vectored(env.store, env.vectors, f"e{i}", "t1", hash_vector(f"v{i}"))
    env.vectors = VectorStore(env.conn, env.indexes, model_name=MODEL, batch_size=2)
    stats = await env.vectors.load_tenant("t1")
    assert stats.loaded == 5
    assert await env.indexes.count("t1") == 5


async def test_a_tenant_without_vectors_still_counts_as_loaded(env: Env) -> None:
    stats = await env.vectors.load_tenant("t1")
    assert (stats.loaded, stats.discarded) == (0, 0)
    assert await env.indexes.is_loaded("t1")
    assert await env.indexes.search("t1", hash_vector("q"), 3) == []


BAD_ROWS = {
    "wrong-dim": (10, MODEL, blob(np.ones(10) / np.sqrt(10))),
    "other-model": (EMBED_DIM, "old-model", blob(hash_vector("z"))),
    "short-blob": (EMBED_DIM, MODEL, b"\x00" * 100),
    "nan": (EMBED_DIM, MODEL, blob(np.full(EMBED_DIM, np.nan))),
    "not-unit": (EMBED_DIM, MODEL, blob(hash_vector("z") * 2)),
}


@pytest.mark.parametrize("name", list(BAD_ROWS))
async def test_bad_rows_are_deleted_and_good_rows_still_load(env: Env, name: str) -> None:
    good = await add_vectored(env.store, env.vectors, "good", "t1", hash_vector("g"))
    await put_entry(env.store, "bad", "t1")
    dim, model, data = BAD_ROWS[name]
    await raw_vector_row(env.conn, "bad", "t1", dim, model, data)
    env.restart()
    stats = await env.vectors.load_tenant("t1")
    assert (stats.loaded, stats.discarded) == (1, 1)
    assert await fetch(env.conn, "SELECT entry_id FROM cache_vectors") == [("good",)]
    assert [i for i, _ in await env.indexes.search("t1", hash_vector("g"), 5)] == [good]


async def test_vector_row_with_the_wrong_tenant_is_never_loaded(env: Env) -> None:
    await put_entry(env.store, "e1", "t1")  # entry belongs to t1
    await raw_vector_row(env.conn, "e1", "t2", EMBED_DIM, MODEL, blob(hash_vector("a")))
    env.restart()
    t2 = await env.vectors.load_tenant("t2")
    t1 = await env.vectors.load_tenant("t1")
    assert (t2.loaded, t2.discarded) == (0, 1)
    assert (t1.loaded, t1.discarded) == (0, 0)
    assert await env.indexes.count("t1") == 0
    assert await fetch(env.conn, "SELECT * FROM cache_vectors") == []


async def test_candidates_return_entry_metadata(env: Env) -> None:
    v1 = await add_vectored(
        env.store,
        env.vectors,
        "e1",
        "t1",
        hash_vector("a"),
        semantic_query="hello",
        completion_tokens=9,
        compat_hash="ch",
    )
    v2 = await add_vectored(
        env.store,
        env.vectors,
        "e2",
        "t2",
        hash_vector("b"),
        semantic_query=None,
        l2_eligible=False,
    )
    assert await env.vectors.candidates([]) == {}
    rows = await env.vectors.candidates([v1, v2, 999])
    assert set(rows) == {v1, v2}
    c = rows[v1]
    assert (c.entry_id, c.tenant_id, c.exact_key, c.compat_hash) == ("e1", "t1", "key-t1-e1", "ch")
    assert (c.semantic_query, c.l2_eligible, c.completion_tokens, c.expires_at) == (
        "hello",
        True,
        9,
        FAR,
    )
    assert rows[v2].semantic_query is None
    assert not rows[v2].l2_eligible


async def test_deleting_an_entry_removes_its_vector_row(env: Env) -> None:
    await add_vectored(env.store, env.vectors, "e1", "t1", hash_vector("a"))
    await env.store.delete("t1", "key-t1-e1")
    assert await fetch(env.conn, "SELECT * FROM cache_vectors") == []
