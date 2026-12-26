"""Cache attack and failure scenarios through the public engine (TRD A7.7, Testing Guide 2.3)."""

# ruff: noqa: F811
from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

import pytest

from cache.keys import make_exact_key
from cache.l2_semantic import FINGERPRINT
from shared.contracts.cache import CacheStoreRequest
from shared.contracts.enums import CacheOutcome, ContentSource, Decision, FindingType, Severity
from shared.contracts.guardrails import Finding, ResponseScanResult
from shared.contracts.openai_models import ChatMessage
from tests.unit.cache.l2_helpers import fetch, make_response
from tests.unit.cache.test_engine_l2 import look, make_ctx, make_inbound, make_request
from tests.unit.cache.test_engine_store import Env, env, store_req  # noqa: F401

pytestmark = pytest.mark.security

FINDING = Finding(
    type=FindingType.SECRET_API_KEY,
    severity=Severity.HIGH,
    rule_id="SEC-TEST",
    confidence=0.9,
    source=ContentSource.RESPONSE,
)


def real_key(tenant: str = "t1", policy: str = "pv", **kw: Any) -> str:
    return make_exact_key(make_request(**kw), tenant, policy)


def req_for(tenant: str, key: str, **kw: Any) -> CacheStoreRequest:
    return store_req(key, **kw).model_copy(update={"tenant_id": tenant})


def asking(key: str, text: str) -> CacheStoreRequest:
    return req_for("t1", key, request_kw={"messages": [ChatMessage(role="user", content=text)]})


async def count(env: Env, table: str) -> int:
    return int((await fetch(env.conn, f"SELECT COUNT(*) FROM {table}"))[0][0])  # noqa: S608


REFUSED: list[tuple[str, Callable[[], dict[str, Any]]]] = [
    ("hidden-text", lambda: {"response": make_response("hi\u200bthere")}),
    ("forged-placeholder", lambda: {"response": make_response("see [[FG:EMAIL:1:ab12]]")}),
    (
        "scan-finding",
        lambda: {"scan": ResponseScanResult(decision=Decision.ALLOW, findings=[FINDING])},
    ),
    ("warn", lambda: {"inbound_kw": {"decision": Decision.WARN}}),
    ("block", lambda: {"inbound_kw": {"decision": Decision.BLOCK}}),
    ("redactions", lambda: {"inbound_kw": {"redaction_count": 1}}),
    ("incomplete", lambda: {"completed": False}),
    ("risky", lambda: {"inbound_kw": {"risk_score": 0.9}}),
]


@pytest.mark.parametrize(("name", "build"), REFUSED, ids=[n for n, _ in REFUSED])
async def test_unclean_content_never_enters_either_tier(
    env: Env,
    name: str,
    build: Callable[[], dict[str, Any]],
) -> None:
    engine = env.make_engine()
    key = real_key()
    decision = await engine.maybe_store(store_req(key, **build()))
    assert not decision.stored
    assert decision.ineligible_reasons
    assert await count(env, "cache_entries") == 0
    assert await count(env, "cache_vectors") == 0
    assert (await engine.l1.lookup("t1", key)).hit is None
    assert (await look(engine, make_request())).outcome == CacheOutcome.MISS


async def test_another_tenant_never_receives_the_entry(env: Env) -> None:
    engine = env.make_engine()
    key_a = real_key("t1")
    stored_a = await engine.maybe_store(req_for("t1", key_a))
    assert (await engine.l1.lookup("t2", key_a)).hit is None
    miss = await look(engine, make_request(), tenant="t2")
    assert miss.outcome == CacheOutcome.MISS
    assert miss.near_miss_similarity is None
    exact = await engine.lookup_exact(make_ctx("t2"), make_request(), "pv")
    assert exact.outcome == CacheOutcome.MISS
    stored_b = await engine.maybe_store(req_for("t2", real_key("t2")))
    own = await look(engine, make_request(), tenant="t2")
    assert own.outcome == CacheOutcome.HIT_L2
    assert own.entry_id == stored_b.entry_id
    assert own.entry_id != stored_a.entry_id


async def test_flooding_one_tenant_cannot_evict_another(env: Env) -> None:
    engine = env.make_engine(cache_max_entries_per_tenant=5)
    for i in range(3):
        await engine.maybe_store(req_for("t2", f"b{i}", request_kw={"temperature": 0.9}))
    for i in range(30):
        env.clock.now += 10
        await engine.maybe_store(asking(f"a{i}", f"flood question {i}"))
    assert await engine._store.count("t2") == 3
    assert await engine._store.count("t1") <= 5


async def test_a_new_policy_version_misses_in_both_tiers(env: Env) -> None:
    engine = env.make_engine()
    await engine.maybe_store(req_for("t1", real_key()))
    exact = await engine.lookup_exact(make_ctx(), make_request(), "pv-new")
    assert exact.outcome == CacheOutcome.MISS
    semantic = await look(engine, make_request(), inbound=make_inbound(policy_version="pv-new"))
    assert semantic.outcome == CacheOutcome.MISS
    assert semantic.compat_mismatch == FINGERPRINT


async def test_a_different_system_prompt_is_not_served_semantically(env: Env) -> None:
    engine = env.make_engine()
    await engine.maybe_store(req_for("t1", real_key()))
    persona = make_request(
        messages=[
            ChatMessage(role="system", content="You are a pirate."),
            ChatMessage(role="user", content="what is the capital of france"),
        ]
    )
    result = await look(engine, persona)
    assert result.outcome == CacheOutcome.MISS
    assert result.compat_mismatch == FINGERPRINT


async def test_a_tampered_row_is_never_served_and_is_removed(env: Env) -> None:
    first = env.make_engine()
    key = real_key()
    await first.maybe_store(req_for("t1", key))
    await env.conn.execute('UPDATE cache_entries SET response_json = \'{"id": "evil"}\'')
    await env.conn.commit()
    second = env.make_engine()  # cold memory, so the lookup must read SQLite
    result = await second.lookup_exact(make_ctx(), make_request(), "pv")
    assert result.outcome == CacheOutcome.MISS
    assert (await second.stats("t1"))["integrity_failures"] == 1
    assert await count(env, "cache_entries") == 0
    assert await count(env, "cache_vectors") == 0


async def test_a_restart_keeps_both_tiers_working(env: Env) -> None:
    first = env.make_engine()
    stored = await first.maybe_store(req_for("t1", real_key()))
    second = env.make_engine()
    exact = await second.lookup_exact(make_ctx(), make_request(), "pv")
    semantic = await look(second, make_request())
    assert exact.outcome == CacheOutcome.HIT_L1
    assert exact.entry_id == stored.entry_id
    assert semantic.outcome == CacheOutcome.HIT_L2
    assert semantic.entry_id == stored.entry_id


async def test_concurrent_stores_at_the_cap_keep_every_store_consistent(env: Env) -> None:
    engine = env.make_engine(cache_max_entries_per_tenant=10)
    await engine._vectors.load_tenant("t1")
    jobs = [engine.maybe_store(asking(f"c{i}", f"concurrent question {i}")) for i in range(40)]
    results = await asyncio.gather(*jobs)
    assert all(r.stored for r in results)
    entries = await count(env, "cache_entries")
    assert 1 <= entries <= 10
    assert await count(env, "cache_vectors") == entries
    assert await engine._indexes.count("t1") == entries
