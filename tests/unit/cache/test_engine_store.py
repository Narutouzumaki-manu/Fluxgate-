"""Real maybe_store, eviction, TTL, sweeper and persisted L2 hits (M1-11 step 5)."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import aiosqlite
import pytest

from cache.engine import TieredCacheEngine
from cache.keys import semantic_query_text
from shared.contracts.cache import CacheKeys, CacheStoreRequest
from shared.contracts.enums import CacheBypassReason as B
from shared.contracts.enums import CacheOutcome
from tests.unit.cache.db_helpers import open_migrated_db
from tests.unit.cache.fake_embedder import FakeEmbedder
from tests.unit.cache.l2_helpers import fetch
from tests.unit.cache.test_eligibility import make_store
from tests.unit.cache.test_engine_l2 import BoomEmbedder, look, make_request, make_settings

START = 1_000_000


class Clock:
    def __init__(self, now: int = START) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


@dataclass
class Env:
    conn: aiosqlite.Connection
    clock: Clock
    fake: FakeEmbedder
    engines: list[TieredCacheEngine] = field(default_factory=list)

    def make_engine(
        self,
        *,
        embedder: FakeEmbedder | None = None,
        jitter: Callable[[], float] = lambda: 0.5,
        **settings_kw: Any,
    ) -> TieredCacheEngine:
        engine = TieredCacheEngine(
            make_settings(**settings_kw),
            self.conn,
            now_ms=self.clock,
            embedder=embedder or self.fake,
            jitter=jitter,
        )
        self.engines.append(engine)
        return engine


@pytest.fixture
async def env(tmp_path: Path) -> AsyncIterator[Env]:
    conn = await open_migrated_db(tmp_path / "store.db")
    e = Env(conn, Clock(), FakeEmbedder())
    yield e
    for engine in e.engines:
        engine.close()
    await conn.close()


def store_req(key: str = "x", **kw: Any) -> CacheStoreRequest:
    return make_store(**kw).model_copy(update={"keys": CacheKeys(exact_key=key)})


async def scalar(env: Env, sql: str) -> Any:
    return (await fetch(env.conn, sql))[0][0]


async def test_a_clean_response_is_stored_and_served_by_both_tiers(env: Env) -> None:
    engine = env.make_engine()
    decision = await engine.maybe_store(store_req())
    assert decision.stored
    assert decision.entry_id
    assert decision.ineligible_reasons == []
    text = semantic_query_text(make_request(), None)
    rows = await fetch(
        env.conn,
        "SELECT tenant_id, exact_key, policy_version, model_requested, model_served, "
        "provider_id, semantic_query, l2_eligible, prompt_tokens, completion_tokens, "
        "finish_reason, created_at, risk_score FROM cache_entries",
    )
    assert rows == [("t1", "x", "pv", "m", "m", None, text, 1, 3, 5, "stop", START, 0.0)]
    assert await scalar(env, "SELECT compat_hash FROM cache_entries") != ""
    assert (await engine.l1.lookup("t1", "x")).hit is not None
    result = await look(engine, make_request())
    assert result.outcome == CacheOutcome.HIT_L2
    assert result.entry_id == decision.entry_id
    assert (await engine.stats("t1"))["stores"] == 1


async def test_an_l1_only_response_has_no_vector_and_no_semantic_fields(env: Env) -> None:
    engine = env.make_engine()
    decision = await engine.maybe_store(store_req(request_kw={"temperature": 0.9}))
    assert decision.stored
    rows = await fetch(
        env.conn, "SELECT l2_eligible, compat_hash, semantic_query FROM cache_entries"
    )
    assert rows == [(0, "", None)]
    assert await scalar(env, "SELECT COUNT(*) FROM cache_vectors") == 0
    assert (await engine.l1.lookup("t1", "x")).hit is not None


async def test_an_ineligible_response_is_refused_with_every_reason(env: Env) -> None:
    engine = env.make_engine()
    decision = await engine.maybe_store(
        store_req(completed=False, inbound_kw={"redaction_count": 1})
    )
    assert not decision.stored
    assert decision.entry_id is None
    assert decision.ineligible_reasons == [B.INCOMPLETE_RESPONSE, B.PII_OR_SECRET_PRESENT]
    assert await scalar(env, "SELECT COUNT(*) FROM cache_entries") == 0
    assert (await engine.stats("t1"))["store_refused"] == 1


async def test_a_disabled_cache_stores_nothing(env: Env) -> None:
    engine = env.make_engine(cache_enabled=False)
    decision = await engine.maybe_store(store_req())
    assert not decision.stored
    assert decision.ineligible_reasons == [B.CACHE_DISABLED]


async def test_a_storage_failure_fails_open_and_writes_nothing(env: Env) -> None:
    engine = env.make_engine(embedder=BoomEmbedder())
    decision = await engine.maybe_store(store_req())
    assert not decision.stored
    assert decision.ineligible_reasons == [B.CACHE_ERROR]
    assert await scalar(env, "SELECT COUNT(*) FROM cache_entries") == 0
    assert (await engine.stats("t1"))["errors"] == 1


@pytest.mark.parametrize(
    ("ttl", "jitter", "seconds"),
    [
        (100, 0.0, 90),
        (100, 0.5, 100),
        (100, 1.0, 110),
        (None, 0.5, 86_400),
        (0, 0.5, 86_400),
        (-5, 0.5, 86_400),
        (10**9, 1.0, 604_800),
    ],
)
async def test_ttl_has_jitter_a_default_and_a_cap(
    env: Env, ttl: int | None, jitter: float, seconds: int
) -> None:
    engine = env.make_engine(jitter=lambda: jitter)
    assert (await engine.maybe_store(store_req(ttl_seconds=ttl))).stored
    span = await scalar(env, "SELECT expires_at - created_at FROM cache_entries")
    assert abs(span - seconds * 1000) <= 1


async def test_a_full_tenant_evicts_its_least_recently_used_entries(env: Env) -> None:
    engine = env.make_engine(cache_max_entries_per_tenant=3)
    await engine._vectors.load_tenant("t1")  # so FAISS removals are visible
    for i in range(4):
        env.clock.now += 1000
        assert (await engine.maybe_store(store_req(f"k{i}"))).stored
    keys = await fetch(env.conn, "SELECT exact_key FROM cache_entries ORDER BY created_at")
    assert keys == [("k2",), ("k3",)]
    assert await scalar(env, "SELECT COUNT(*) FROM cache_vectors") == 2
    assert await engine._indexes.count("t1") == 2
    assert (await engine.stats("t1"))["evictions"] == 2


async def test_storing_the_same_key_again_replaces_entry_and_vector(env: Env) -> None:
    engine = env.make_engine()
    await engine._vectors.load_tenant("t1")
    first = await engine.maybe_store(store_req("k"))
    second = await engine.maybe_store(store_req("k"))
    assert first.entry_id == second.entry_id
    assert await scalar(env, "SELECT COUNT(*) FROM cache_entries") == 1
    assert await scalar(env, "SELECT COUNT(*) FROM cache_vectors") == 1
    assert await engine._indexes.count("t1") == 1


async def test_l2_hits_are_written_by_the_flush(env: Env) -> None:
    engine = env.make_engine()
    await engine.maybe_store(store_req())
    env.clock.now += 5000
    for _ in range(2):
        assert (await look(engine, make_request())).outcome == CacheOutcome.HIT_L2
    assert await engine.flush_hit_counters() == 2
    rows = await fetch(env.conn, "SELECT hit_count_l2, last_hit_at FROM cache_entries")
    assert rows == [(2, env.clock.now)]
    assert await engine.flush_hit_counters() == 0


async def test_sweep_removes_only_expired_entries_with_their_vectors(env: Env) -> None:
    engine = env.make_engine()
    await engine._vectors.load_tenant("t1")
    await engine.maybe_store(store_req("old", ttl_seconds=10))
    await engine.maybe_store(store_req("new", ttl_seconds=1000))
    assert await engine.sweep_once() == 0
    env.clock.now += 11_000
    assert await engine.sweep_once() == 1
    assert await fetch(env.conn, "SELECT exact_key FROM cache_entries") == [("new",)]
    assert await scalar(env, "SELECT COUNT(*) FROM cache_vectors") == 1
    assert await engine._indexes.count("t1") == 1
    assert (await engine.stats("t1"))["expired"] == 1


async def test_sweeper_loop_does_nothing_when_already_stopped(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = env.make_engine()
    calls: list[int] = []

    async def fake_sweep(limit: int = 500) -> int:
        calls.append(limit)
        return 0

    monkeypatch.setattr(engine, "sweep_once", fake_sweep)
    stop = asyncio.Event()
    stop.set()
    await asyncio.wait_for(engine.run_sweeper(stop, interval_s=0.001), 2)
    assert calls == []


async def test_sweeper_loop_survives_an_error_and_keeps_going(
    env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine = env.make_engine()
    stop = asyncio.Event()
    calls: list[int] = []

    async def flaky(limit: int = 500) -> int:
        calls.append(limit)
        if len(calls) == 1:
            raise RuntimeError("database is locked")
        stop.set()
        return 0

    monkeypatch.setattr(engine, "sweep_once", flaky)
    await asyncio.wait_for(engine.run_sweeper(stop, interval_s=0.001), 2)
    assert len(calls) == 2
    assert engine.sweep_errors == 1


async def test_many_concurrent_stores_all_land(env: Env) -> None:
    engine = env.make_engine()
    results = await asyncio.gather(*(engine.maybe_store(store_req(f"k{i}")) for i in range(20)))
    assert all(r.stored for r in results)
    assert await engine._store.count("t1") == 20
