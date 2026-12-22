"""The cache engine's real exact lookup (M1-9 step 6)."""

from __future__ import annotations

import statistics
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import aiosqlite
import pytest

from cache import build_cache_engine
from cache.engine import TieredCacheEngine
from cache.keys import make_exact_key
from cache.l1 import L1Cache
from cache.store import NewEntry
from shared.config import Settings
from shared.contracts.cache import CacheKeys, CacheStoreRequest
from shared.contracts.context import RequestContext, TenantContext
from shared.contracts.enums import (
    CacheBypassReason,
    CacheOutcome,
    Decision,
    ProviderName,
    Severity,
)
from shared.contracts.guardrails import GuardrailResult, ResponseScanResult
from shared.contracts.openai_models import (
    ChatCompletionChoice,
    ChatCompletionRequest,
    ChatCompletionResponse,
    ChatCompletionUsage,
    ChatMessage,
)
from shared.contracts.protocols import CacheEngine
from shared.db.connection import open_db
from tests.unit.cache.db_helpers import open_migrated_db

START = 1_000_000


class Clock:
    def __init__(self, now: int = START) -> None:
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


def _ctx(tenant: str = "t1", *, cache_enabled: bool = True) -> RequestContext:
    context = TenantContext(
        tenant_id=tenant, key_id="k1", key_prefix="fgx-test0001", cache_enabled=cache_enabled
    )
    return RequestContext(
        request_id="req_CACHE001", tenant=context, received_at_unix_ms=1_700_000_000_000
    )


def _request(text: str = "What time does the shop open?", **fields: Any) -> ChatCompletionRequest:
    return ChatCompletionRequest.model_validate(
        {"model": "m", "messages": [{"role": "user", "content": text}], **fields}
    )


def _response(text: str = "Nine o'clock.") -> ChatCompletionResponse:
    message = ChatMessage(role="assistant", content=text)
    choice = ChatCompletionChoice(index=0, message=message, finish_reason="stop")
    usage = ChatCompletionUsage(prompt_tokens=3, completion_tokens=4, total_tokens=7)
    return ChatCompletionResponse(id="r1", created=5, model="m", choices=[choice], usage=usage)


def _entry(
    request: ChatCompletionRequest,
    tenant: str = "t1",
    policy: str = "pv",
    entry_id: str = "id1",
    expires_at: int = START + 100_000,
) -> NewEntry:
    return NewEntry(
        entry_id=entry_id,
        tenant_id=tenant,
        exact_key=make_exact_key(request, tenant, policy),
        compat_hash="",
        policy_version=policy,
        model_requested="m",
        model_served="m",
        response=_response(),
        created_at=START,
        expires_at=expires_at,
    )


def _engine(db: aiosqlite.Connection, clock: Clock, **settings: Any) -> TieredCacheEngine:
    return TieredCacheEngine(Settings(_env_file=None, **settings), db, now_ms=clock)


def _inbound(request: ChatCompletionRequest) -> GuardrailResult:
    return GuardrailResult(
        request_id="req_1",
        decision=Decision.ALLOW,
        risk_score=0.0,
        risk_level=Severity.INFO,
        sanitized_request=request,
        policy_name="p",
        policy_version="pv",
    )


# ------------------------------------------------------------------ miss and hit


async def test_a_miss_carries_the_keys(db: aiosqlite.Connection) -> None:
    result = await _engine(db, Clock()).lookup_exact(_ctx(), _request(), "pv")
    assert result.outcome is CacheOutcome.MISS
    assert result.hit is False
    assert result.response is None
    assert result.keys == CacheKeys(
        exact_key=make_exact_key(_request(), "t1", "pv"), cache_scope=None
    )
    assert result.latency_ms >= 0


async def test_a_stored_entry_is_a_hit_with_a_fresh_id_and_the_original_usage(
    db: aiosqlite.Connection,
) -> None:
    clock = Clock()
    engine = _engine(db, clock)
    request = _request()
    await engine.l1.store(_entry(request))
    clock.now = START + 30_500
    result = await engine.lookup_exact(_ctx(), request, "pv")
    assert result.outcome is CacheOutcome.HIT_L1
    assert result.hit is True
    assert result.entry_id == "id1"
    assert result.age_seconds == 30
    assert result.ttl_remaining_seconds == 69
    response = result.response
    assert response is not None
    assert response.id.startswith("chatcmpl-fg-")
    assert response.created == (START + 30_500) // 1000
    assert response.usage == _response().usage
    skip = {"id", "created"}
    assert response.model_dump(exclude=skip) == _response().model_dump(exclude=skip)
    assert result.keys is not None
    assert result.keys.exact_key == make_exact_key(request, "t1", "pv")


async def test_every_hit_is_a_private_copy_with_its_own_id(db: aiosqlite.Connection) -> None:
    engine = _engine(db, Clock())
    request = _request()
    await engine.l1.store(_entry(request))
    first = (await engine.lookup_exact(_ctx(), request, "pv")).response
    second = (await engine.lookup_exact(_ctx(), request, "pv")).response
    assert first is not None
    assert second is not None
    assert first.id != second.id
    first.choices[0].message.content = "changed by the caller"
    third = (await engine.lookup_exact(_ctx(), request, "pv")).response
    assert third is not None
    assert third.choices[0].message.content == "Nine o'clock."


MISSING_VARIANTS: dict[str, tuple[str, ChatCompletionRequest, str]] = {
    "other tenant": ("t2", _request(), "pv"),
    "other policy version": ("t1", _request(), "pw"),
    "other question": ("t1", _request("What time does it close?"), "pv"),
    "other temperature": ("t1", _request(temperature=0.5), "pv"),
    "other model": ("t1", _request(model="other"), "pv"),
    "other scope": ("t1", _request(fluxgate={"cache_scope": "demo"}), "pv"),
}


@pytest.mark.parametrize("name", sorted(MISSING_VARIANTS))
async def test_anything_that_can_change_the_answer_is_a_miss(
    db: aiosqlite.Connection, name: str
) -> None:
    engine = _engine(db, Clock())
    await engine.l1.store(_entry(_request()))
    tenant, request, policy = MISSING_VARIANTS[name]
    result = await engine.lookup_exact(_ctx(tenant), request, policy)
    assert result.outcome is CacheOutcome.MISS


HIT_VARIANTS = {
    "stream flag": _request(stream=True, stream_options={"include_usage": True}),
    "user field": _request(user="u1"),
    "fluxgate options": _request(fluxgate={"semantic_query": "q", "cache": "exact_only"}),
    "trailing whitespace": _request("What time does the shop open?  \n"),
}


@pytest.mark.parametrize("name", sorted(HIT_VARIANTS))
async def test_things_that_cannot_change_the_answer_still_hit(
    db: aiosqlite.Connection, name: str
) -> None:
    engine = _engine(db, Clock())
    await engine.l1.store(_entry(_request()))
    result = await engine.lookup_exact(_ctx(), HIT_VARIANTS[name], "pv")
    assert result.outcome is CacheOutcome.HIT_L1


async def test_a_cache_scope_partitions_entries_and_is_reported(db: aiosqlite.Connection) -> None:
    engine = _engine(db, Clock())
    scoped = _request(fluxgate={"cache_scope": "demo"})
    await engine.l1.store(_entry(scoped))
    hit = await engine.lookup_exact(_ctx(), scoped, "pv")
    assert hit.outcome is CacheOutcome.HIT_L1
    assert hit.keys is not None
    assert hit.keys.cache_scope == "demo"
    result = await engine.lookup_exact(_ctx(), _request(), "pv")
    assert result.outcome is CacheOutcome.MISS


async def test_an_expired_entry_is_a_miss(db: aiosqlite.Connection) -> None:
    clock = Clock()
    engine = _engine(db, clock)
    request = _request()
    await engine.l1.store(_entry(request, expires_at=START + 5_000))
    clock.now = START + 5_000
    assert (await engine.lookup_exact(_ctx(), request, "pv")).outcome is CacheOutcome.MISS


async def test_a_tampered_row_is_a_miss_and_is_counted(db: aiosqlite.Connection) -> None:
    clock = Clock()
    request = _request()
    await _engine(db, clock).l1.store(_entry(request))
    await db.execute("UPDATE cache_entries SET response_json = '{\"x\": 1}'")
    await db.commit()
    restarted = _engine(db, clock)  # fresh memory: the load goes through the integrity check
    assert (await restarted.lookup_exact(_ctx(), request, "pv")).outcome is CacheOutcome.MISS
    assert (await restarted.stats("t1"))["integrity_failures"] == 1


# ---------------------------------------------------------------------- bypasses


@pytest.fixture
def no_lookup(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(_self: L1Cache, *_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("the cache must not be read on a bypass")

    monkeypatch.setattr(L1Cache, "lookup", forbidden)


async def test_a_globally_disabled_cache_bypasses(
    db: aiosqlite.Connection, no_lookup: None
) -> None:
    del no_lookup
    result = await _engine(db, Clock(), cache_enabled=False).lookup_exact(_ctx(), _request(), "pv")
    assert result.outcome is CacheOutcome.BYPASS
    assert result.bypass_reason is CacheBypassReason.CACHE_DISABLED


async def test_a_tenant_with_the_cache_off_bypasses(
    db: aiosqlite.Connection, no_lookup: None
) -> None:
    del no_lookup
    ctx = _ctx(cache_enabled=False)
    result = await _engine(db, Clock()).lookup_exact(ctx, _request(), "pv")
    assert result.bypass_reason is CacheBypassReason.CACHE_DISABLED


async def test_a_client_opt_out_bypasses(db: aiosqlite.Connection, no_lookup: None) -> None:
    del no_lookup
    request = _request(fluxgate={"cache": "bypass"})
    result = await _engine(db, Clock()).lookup_exact(_ctx(), request, "pv")
    assert result.outcome is CacheOutcome.BYPASS
    assert result.bypass_reason is CacheBypassReason.CLIENT_OPT_OUT


async def test_a_request_that_cannot_be_canonicalized_bypasses_with_an_error(
    db: aiosqlite.Connection,
) -> None:
    engine = _engine(db, Clock())
    result = await engine.lookup_exact(_ctx(), _request(presence_penalty=float("nan")), "pv")
    assert result.outcome is CacheOutcome.BYPASS
    assert result.bypass_reason is CacheBypassReason.CACHE_ERROR
    assert (await engine.stats("t1"))["errors"] == 1


async def test_a_database_problem_fails_open_and_stats_still_answer(tmp_path: Path) -> None:
    conn = await open_db(tmp_path / "plain.db")  # not migrated: no cache_entries table
    try:
        engine = TieredCacheEngine(Settings(_env_file=None), conn)
        result = await engine.lookup_exact(_ctx(), _request(), "pv")
        assert result.outcome is CacheOutcome.BYPASS
        assert result.bypass_reason is CacheBypassReason.CACHE_ERROR
        stats = await engine.stats("t1")
        assert stats["entries"] == 0
        assert stats["stats_error"] is True
        assert stats["errors"] == 1
    finally:
        await conn.close()


# ----------------------------------------------------------- stats and the rest


async def test_stats_report_entries_and_counters(db: aiosqlite.Connection) -> None:
    engine = _engine(db, Clock())
    request = _request()
    await engine.l1.store(_entry(request))
    await engine.lookup_exact(_ctx(), request, "pv")
    await engine.lookup_exact(_ctx(), request, "pv")
    await engine.lookup_exact(_ctx(), _request("other"), "pv")
    await engine.lookup_exact(_ctx(), _request(fluxgate={"cache": "bypass"}), "pv")
    stats = await engine.stats("t1")
    assert stats == {
        "tenant_id": "t1",
        "entries": 1,
        "l1_hits": 2,
        "l2_hits": 0,
        "misses": 1,
        "l2_misses": 0,
        "bypasses": 1,
        "l2_bypasses": 0,
        "errors": 0,
        "integrity_failures": 0,
        "stats_error": False,
    }


async def test_hit_counters_are_only_persisted_when_flushed(
    db: aiosqlite.Connection,
) -> None:
    engine = _engine(db, Clock())
    request = _request()
    await engine.l1.store(_entry(request))
    await engine.lookup_exact(_ctx(), request, "pv")

    cursor = await db.execute("SELECT hit_count_l1 FROM cache_entries")
    row = await cursor.fetchone()
    await cursor.close()
    assert row is not None
    assert row[0] == 0

    assert await engine.flush_hit_counters() == 1
    cursor = await db.execute("SELECT hit_count_l1 FROM cache_entries")
    row = await cursor.fetchone()
    await cursor.close()
    assert row is not None
    assert row[0] == 1


async def test_pinned_until_later_packages_l2_store_and_invalidate_do_nothing(
    db: aiosqlite.Connection,
) -> None:
    engine = _engine(db, Clock())
    request = _request()
    semantic = await engine.lookup_semantic(
        _ctx(), request, _inbound(request), CacheKeys(exact_key="a" * 64)
    )
    assert semantic.outcome is CacheOutcome.BYPASS
    store_request = CacheStoreRequest(
        tenant_id="t1",
        keys=CacheKeys(exact_key="a" * 64),
        sanitized_request=request,
        response=_response(),
        guardrail_inbound=_inbound(request),
        response_scan=ResponseScanResult(decision=Decision.ALLOW),
        provider=ProviderName.GROQ,
        model_served="m",
    )
    decision = await engine.maybe_store(store_request)

    assert decision.stored is False
    assert decision.ineligible_reasons == [CacheBypassReason.CACHE_DISABLED]
    await engine.l1.store(_entry(request))
    assert await engine.invalidate("t1", all_entries=True) == 0
    assert (await engine.stats("t1"))["entries"] == 1


async def test_the_builder_returns_an_engine_that_satisfies_the_protocol(
    db: aiosqlite.Connection,
) -> None:
    engine = build_cache_engine(Settings(_env_file=None), db)
    assert isinstance(engine, CacheEngine)
    assert isinstance(engine, TieredCacheEngine)


@pytest.mark.perf
async def test_exact_lookup_cost(
    db: aiosqlite.Connection, capsys: pytest.CaptureFixture[str]
) -> None:
    engine = _engine(db, Clock())
    text = "word " * 400  # about 2,000 characters
    stored = [_request(f"hit {i} {text}") for i in range(10)]
    for i, request in enumerate(stored):
        await engine.l1.store(_entry(request, entry_id=f"id-{i}"))

    hit_times: list[float] = []
    for _ in range(10):
        for request in stored:
            started = time.perf_counter()
            await engine.lookup_exact(_ctx(), request, "pv")
            hit_times.append((time.perf_counter() - started) * 1000)

    miss_times: list[float] = []
    for i in range(200):
        request = _request(f"miss {i} {text}")
        started = time.perf_counter()
        await engine.lookup_exact(_ctx(), request, "pv")
        miss_times.append((time.perf_counter() - started) * 1000)

    def line(name: str, values: list[float]) -> str:
        ordered = sorted(values)
        p95 = ordered[int(len(ordered) * 0.95)]
        return f"{name}: n={len(values)} p50 {statistics.median(values):.3f} ms, p95 {p95:.3f} ms"

    with capsys.disabled():
        print("\nlookup_exact cost, key + L1 (about 2,000-char prompts, one machine, no coverage):")
        print(line("hit ", hit_times), "(budget p95 2 ms)")
        print(line("miss", miss_times))
