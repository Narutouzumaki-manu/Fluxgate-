"""Tests for the combined L1 cache and its timing (M1-9 step 5)."""

from __future__ import annotations

import statistics
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import aiosqlite
import pytest

from cache.l1 import L1Cache
from cache.l1_memory import L1Memory
from cache.store import CacheStore, NewEntry
from shared.contracts.openai_models import (
    ChatCompletionChoice,
    ChatCompletionResponse,
    ChatCompletionUsage,
    ChatMessage,
)
from tests.unit.cache.db_helpers import open_migrated_db

KEY = "k" * 64


class Clock:
    def __init__(self, now: int = 1_000_000) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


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
    usage = ChatCompletionUsage(prompt_tokens=3, completion_tokens=4, total_tokens=7)
    return ChatCompletionResponse(id="r1", created=5, model="m", choices=[choice], usage=usage)


def _new(
    tenant: str = "t1",
    key: str = KEY,
    text: str = "hello",
    entry_id: str = "id1",
    created_at: int = 1_000_000,
    expires_at: int = 1_100_000,
) -> NewEntry:
    return NewEntry(
        entry_id=entry_id,
        tenant_id=tenant,
        exact_key=key,
        compat_hash="",
        policy_version="pv",
        model_requested="m",
        model_served="m",
        response=_response(text),
        created_at=created_at,
        expires_at=expires_at,
    )


def _cache(db: aiosqlite.Connection, clock: Clock, **caps: int) -> L1Cache:
    return L1Cache(CacheStore(db), L1Memory(now_ms=clock, **caps), now_ms=clock)


async def test_a_stored_entry_is_a_memory_hit_with_a_private_copy(db: aiosqlite.Connection) -> None:
    cache = _cache(db, Clock())
    await cache.store(_new())
    first = (await cache.lookup("t1", KEY)).hit
    assert first is not None
    assert first.source == "memory"
    assert first.response == _response()
    first.response.choices[0].message.content = "changed by the caller"
    second = (await cache.lookup("t1", KEY)).hit
    assert second is not None
    assert second.response == _response()


async def test_the_cache_keeps_its_own_copy_of_what_was_stored(db: aiosqlite.Connection) -> None:
    cache = _cache(db, Clock())
    entry = _new()
    await cache.store(entry)
    entry.response.choices[0].message.content = "mutated after storing"
    hit = (await cache.lookup("t1", KEY)).hit
    assert hit is not None
    assert hit.response == _response()


async def test_a_new_process_loads_from_sqlite_and_then_serves_from_memory(
    db: aiosqlite.Connection,
) -> None:
    clock = Clock()
    await _cache(db, clock).store(_new())
    restarted = _cache(db, clock)  # fresh memory, same database
    first = (await restarted.lookup("t1", KEY)).hit
    second = (await restarted.lookup("t1", KEY)).hit
    assert first is not None
    assert first.source == "sqlite"
    assert first.response == _response()
    assert second is not None
    assert second.source == "memory"


async def test_a_miss_is_a_plain_miss(db: aiosqlite.Connection) -> None:
    result = await _cache(db, Clock()).lookup("t1", KEY)
    assert result.hit is None
    assert result.integrity_failed is False


async def test_an_expired_entry_misses_in_memory_and_in_sqlite(db: aiosqlite.Connection) -> None:
    clock = Clock()
    cache = _cache(db, clock)
    await cache.store(_new(expires_at=1_050_000))
    clock.now = 1_050_000
    assert (await cache.lookup("t1", KEY)).hit is None
    assert (await _cache(db, clock).lookup("t1", KEY)).hit is None


async def test_one_tenant_never_sees_anothers_entry(db: aiosqlite.Connection) -> None:
    cache = _cache(db, Clock())
    await cache.store(_new(tenant="t1", text="private"))
    assert (await cache.lookup("t2", KEY)).hit is None
    assert (await _cache(db, Clock()).lookup("t2", KEY)).hit is None
    await cache.store(_new(tenant="t2", text="other", entry_id="id2"))
    mine = (await cache.lookup("t1", KEY)).hit
    theirs = (await cache.lookup("t2", KEY)).hit
    assert mine is not None
    assert mine.response == _response("private")
    assert theirs is not None
    assert theirs.response == _response("other")


async def test_age_and_remaining_time_follow_the_clock(db: aiosqlite.Connection) -> None:
    clock = Clock(1_000_000)
    cache = _cache(db, clock)
    await cache.store(_new(created_at=1_000_000, expires_at=1_100_000))
    clock.now = 1_030_500
    hit = (await cache.lookup("t1", KEY)).hit
    assert hit is not None
    assert hit.age_seconds == 30
    assert hit.ttl_remaining_seconds == 69


async def test_storing_again_replaces_the_answer_and_keeps_the_id(db: aiosqlite.Connection) -> None:
    cache = _cache(db, Clock())
    first_id = await cache.store(_new(text="old", entry_id="id1"))
    second_id = await cache.store(_new(text="new", entry_id="id2"))
    assert first_id == second_id == "id1"
    hit = (await cache.lookup("t1", KEY)).hit
    assert hit is not None
    assert hit.response == _response("new")
    assert (await _cache(db, Clock()).lookup("t1", KEY)).hit is not None


async def test_a_tampered_row_is_reported_and_never_served(db: aiosqlite.Connection) -> None:
    clock = Clock()
    await _cache(db, clock).store(_new())
    await db.execute("UPDATE cache_entries SET response_json = '{\"x\": 1}'")
    await db.commit()
    cache = _cache(db, clock)
    result = await cache.lookup("t1", KEY)
    assert result.hit is None
    assert result.integrity_failed is True
    again = await cache.lookup("t1", KEY)
    assert again.hit is None
    assert again.integrity_failed is False  # the bad row is gone


async def test_a_memory_hit_does_not_touch_the_database(
    db: aiosqlite.Connection, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = _cache(db, Clock())
    await cache.store(_new())
    calls: list[Any] = []

    async def spy(*args: Any, **_kwargs: Any) -> Any:
        calls.append(args)
        raise AssertionError("the database must not be read on a memory hit")

    monkeypatch.setattr(CacheStore, "get_exact", spy)
    assert (await cache.lookup("t1", KEY)).hit is not None
    assert calls == []


async def test_hit_counters_are_written_only_by_flush(db: aiosqlite.Connection) -> None:
    clock = Clock()
    cache = _cache(db, clock)
    await cache.store(_new())
    for _ in range(3):
        clock.now += 1_000
        await cache.lookup("t1", KEY)

    async def counters() -> tuple[object, ...]:
        cursor = await db.execute("SELECT hit_count_l1, last_hit_at FROM cache_entries")
        row = await cursor.fetchone()
        await cursor.close()
        assert row is not None
        return tuple(row)

    assert await counters() == (0, None)
    assert await cache.flush_hits() == 3
    assert await counters() == (3, 1_003_000)
    assert await cache.flush_hits() == 0
    assert await counters() == (3, 1_003_000)
    await cache.lookup("t1", KEY)
    await cache.flush_hits()
    assert (await counters())[0] == 4


async def test_the_memory_cap_does_not_lose_the_durable_entry(db: aiosqlite.Connection) -> None:
    clock = Clock()
    cache = _cache(db, clock, max_entries=1)
    await cache.store(_new(key="1" * 64, entry_id="a"))
    await cache.store(_new(key="2" * 64, entry_id="b"))
    first = (await cache.lookup("t1", "1" * 64)).hit
    assert first is not None
    assert first.source == "sqlite"  # evicted from memory, still stored


@pytest.mark.perf
async def test_l1_lookup_cost(db: aiosqlite.Connection, capsys: pytest.CaptureFixture[str]) -> None:
    store = CacheStore(db)
    writer = L1Cache(store, L1Memory())
    keys = [f"{i:064d}" for i in range(200)]
    for i, key in enumerate(keys):
        await writer.store(_new(key=key, entry_id=f"id{i}", text="word " * 250))
    memory_times = []
    for _ in range(10):
        for key in keys:
            started = time.perf_counter()
            await writer.lookup("t1", key)
            memory_times.append((time.perf_counter() - started) * 1000)
    cold = L1Cache(store, L1Memory())
    sqlite_times = []
    for key in keys:
        started = time.perf_counter()
        await cold.lookup("t1", key)
        sqlite_times.append((time.perf_counter() - started) * 1000)

    def line(name: str, values: list[float]) -> str:
        ordered = sorted(values)
        p95 = ordered[int(len(ordered) * 0.95)]
        return f"{name}: n={len(values)} p50 {statistics.median(values):.3f} ms, p95 {p95:.3f} ms"

    with capsys.disabled():
        print("\nL1 lookup cost (about 1.5 KB responses, one machine, no coverage):")
        print(line("memory hit  ", memory_times), "(budget p95 2 ms)")
        print(line("sqlite load ", sqlite_times), "(budget p95 8 ms)")
