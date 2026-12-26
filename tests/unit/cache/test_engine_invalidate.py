from __future__ import annotations

from typing import Any

from tests.unit.cache.l2_helpers import fetch
from tests.unit.cache.test_engine_store import Env, env, store_req  # noqa: F401


def req_for(tenant: str, key: str, **kw: Any):  # type: ignore[no-untyped-def]
    return store_req(key, **kw).model_copy(update={"tenant_id": tenant})


async def scalar(env: Env, sql: str) -> Any:  # noqa: F811
    return (await fetch(env.conn, sql))[0][0]


async def test_invalidate_by_entry_is_scoped_to_the_tenant(env: Env) -> None:  # noqa: F811
    engine = env.make_engine()
    stored = await engine.maybe_store(req_for("t1", "k1"))
    assert await engine.invalidate("t2", entry_id=stored.entry_id) == 0
    assert await scalar(env, "SELECT COUNT(*) FROM cache_entries") == 1
    assert await engine.invalidate("t1", entry_id=stored.entry_id) == 1
    assert await engine.invalidate("t1", entry_id=stored.entry_id) == 0
    assert await scalar(env, "SELECT COUNT(*) FROM cache_entries") == 0
    assert await scalar(env, "SELECT COUNT(*) FROM cache_vectors") == 0
    assert (await engine.l1.lookup("t1", "k1")).hit is None  # memory copy gone too


async def test_invalidate_by_model_matches_requested_or_served(env: Env) -> None:  # noqa: F811
    engine = env.make_engine()
    await engine.maybe_store(req_for("t1", "k1", request_kw={"model": "alpha"}))
    served = req_for("t1", "k2").model_copy(update={"model_served": "alpha"})
    await engine.maybe_store(served)
    await engine.maybe_store(req_for("t1", "k3", request_kw={"model": "beta"}))
    await engine.maybe_store(req_for("t2", "k4", request_kw={"model": "alpha"}))
    assert await engine.invalidate("t1", model="alpha") == 2
    keys = await fetch(env.conn, "SELECT exact_key FROM cache_entries ORDER BY exact_key")
    assert keys == [("k3",), ("k4",)]


async def test_entry_and_model_together_count_each_entry_once(env: Env) -> None:  # noqa: F811
    engine = env.make_engine()
    first = await engine.maybe_store(req_for("t1", "k1", request_kw={"model": "alpha"}))
    await engine.maybe_store(req_for("t1", "k2", request_kw={"model": "beta"}))
    assert await engine.invalidate("t1", entry_id=first.entry_id, model="alpha") == 1
    assert await scalar(env, "SELECT COUNT(*) FROM cache_entries") == 1


async def test_invalidate_all_clears_only_that_tenant(env: Env) -> None:  # noqa: F811
    engine = env.make_engine()
    await engine._vectors.load_tenant("t1")
    for key in ("k1", "k2"):
        await engine.maybe_store(req_for("t1", key))
    await engine.maybe_store(req_for("t2", "k3"))
    assert await engine.invalidate("t1", all_entries=True) == 2
    assert await engine._indexes.count("t1") == 0
    assert (await engine.l1.lookup("t1", "k1")).hit is None
    assert (await engine.l1.lookup("t2", "k3")).hit is not None
    assert await fetch(env.conn, "SELECT exact_key FROM cache_entries") == [("k3",)]
    stats = await engine.stats("t1")
    assert stats["invalidated"] == 2
    assert stats["entries"] == 0


async def test_invalidate_without_a_selector_removes_nothing(env: Env) -> None:  # noqa: F811
    engine = env.make_engine()
    await engine.maybe_store(req_for("t1", "k1"))
    assert await engine.invalidate("t1") == 0
    assert await scalar(env, "SELECT COUNT(*) FROM cache_entries") == 1


async def test_eviction_also_drops_the_memory_copy(env: Env) -> None:  # noqa: F811
    engine = env.make_engine(cache_max_entries_per_tenant=3)
    for i in range(4):
        env.clock.now += 1000
        await engine.maybe_store(req_for("t1", f"k{i}"))
    assert engine.l1._memory.get("t1", "k0") is None
    assert engine.l1._memory.get("t1", "k3") is not None
