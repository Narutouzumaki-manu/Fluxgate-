"""Engine-level L2 behaviour (M1-10 step 7)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import aiosqlite
import pytest
import pytest_asyncio

from cache import engine as engine_module
from cache.embedding import Vector
from cache.engine import TieredCacheEngine
from cache.keys import semantic_query_text
from cache.l2_semantic import FINGERPRINT
from shared.config import Settings
from shared.contracts.cache import CacheKeys, CacheResult
from shared.contracts.context import RequestContext, TenantContext
from shared.contracts.enums import CacheBypassReason, CacheOutcome, Decision, Severity
from shared.contracts.guardrails import GuardrailResult
from shared.contracts.openai_models import ChatCompletionRequest, ChatMessage, FluxGateOptions
from tests.unit.cache.db_helpers import open_migrated_db
from tests.unit.cache.fake_embedder import FakeEmbedder, hash_vector, vector_with_cosine
from tests.unit.cache.l2_helpers import new_entry

NOW = 1_000_000
Q1 = "what is the capital of france"
Q2 = "which city is the capital of france"
B = CacheBypassReason


def make_settings(**kw: Any) -> Settings:
    return Settings(_env_file=None, **kw)


def make_ctx(tenant: str = "t1", *, cache_enabled: bool = True) -> RequestContext:
    return RequestContext(
        request_id="req_1",
        tenant=TenantContext(
            tenant_id=tenant, key_id="k1", key_prefix="fgx-test", cache_enabled=cache_enabled
        ),
        received_at_unix_ms=NOW,
    )


def make_request(text: str = Q1, **kw: Any) -> ChatCompletionRequest:
    base: dict[str, Any] = {
        "model": "m",
        "messages": [ChatMessage(role="user", content=text)],
        "temperature": 0.2,
    }
    return ChatCompletionRequest(**{**base, **kw})


def make_inbound(**kw: Any) -> GuardrailResult:
    base: dict[str, Any] = {
        "request_id": "r1",
        "decision": Decision.ALLOW,
        "risk_score": 0.0,
        "risk_level": Severity.INFO,
        "policy_name": "default",
        "policy_version": "pv",
    }
    return GuardrailResult(**{**base, **kw})


class BoomEmbedder(FakeEmbedder):
    async def embed(self, text: str) -> Vector:
        raise RuntimeError("model exploded")


@dataclass
class Env:
    conn: aiosqlite.Connection
    fake: FakeEmbedder
    engine: TieredCacheEngine

    def make_engine(
        self, embedder: FakeEmbedder | None = None, **settings_kw: Any
    ) -> TieredCacheEngine:
        return TieredCacheEngine(
            make_settings(**settings_kw),
            self.conn,
            now_ms=lambda: NOW,
            embedder=embedder or self.fake,
        )


@pytest_asyncio.fixture  # type: ignore[misc, unused-ignore]
async def env(tmp_path: Path) -> AsyncIterator[Env]:
    conn = await open_migrated_db(tmp_path / "eng.db")
    fake = FakeEmbedder()
    e = Env(conn, fake, None)  # type: ignore[arg-type]
    e.engine = e.make_engine()
    yield e
    e.engine.close()
    await conn.close()


async def seed(
    engine: TieredCacheEngine,
    request: ChatCompletionRequest,
    tenant: str = "t1",
    entry_id: str = "e1",
    **kw: Any,
) -> str:
    text = semantic_query_text(request, None)
    assert text is not None
    compat = engine.compat_for(request, tenant, "pv", None)
    return await engine.store_semantic_entry(
        new_entry(entry_id, tenant, compat_hash=compat, semantic_query=text, **kw)
    )


async def look(
    engine: TieredCacheEngine,
    request: ChatCompletionRequest,
    tenant: str = "t1",
    inbound: GuardrailResult | None = None,
    ctx: RequestContext | None = None,
) -> CacheResult:
    return await engine.lookup_semantic(
        ctx or make_ctx(tenant), request, inbound or make_inbound(), CacheKeys(exact_key="x")
    )


async def test_identical_question_is_an_l2_hit(env: Env) -> None:
    await seed(env.engine, make_request())
    r = await look(env.engine, make_request())
    assert r.outcome == CacheOutcome.HIT_L2
    assert r.hit
    assert r.similarity == pytest.approx(1.0, abs=1e-5)
    assert r.entry_id == "e1"
    assert r.response is not None
    assert r.response.id.startswith("chatcmpl-fg-")
    assert r.response.created == NOW // 1000
    assert r.response.choices[0].message.content == "answer"
    assert r.keys is not None
    assert r.keys.compat_hash is not None
    assert r.age_seconds == NOW // 1000
    assert r.ttl_remaining_seconds is not None
    assert r.embed_ms >= 0
    assert r.search_ms >= 0
    assert r.latency_ms >= 0
    stats = await env.engine.stats("t1")
    assert (stats["l2_hits"], stats["l2_misses"], stats["l2_bypasses"]) == (1, 0, 0)


async def test_each_hit_gets_its_own_response_object(env: Env) -> None:
    await seed(env.engine, make_request())
    a = await look(env.engine, make_request())
    b = await look(env.engine, make_request())
    assert a.response is not None
    assert b.response is not None
    assert a.response is not b.response
    assert a.response.id != b.response.id


async def test_paraphrase_is_a_hit(env: Env) -> None:
    text1 = semantic_query_text(make_request(Q1), None)
    text2 = semantic_query_text(make_request(Q2), None)
    assert text1
    assert text2
    env.fake.pin(text2, vector_with_cosine(hash_vector(text1), 0.95, seed=2))
    await seed(env.engine, make_request(Q1))
    r = await look(env.engine, make_request(Q2))
    assert r.outcome == CacheOutcome.HIT_L2
    assert r.similarity == pytest.approx(0.95, abs=1e-3)


async def test_a_miss_reports_the_near_miss_and_keeps_the_keys(env: Env) -> None:
    text1 = semantic_query_text(make_request(Q1), None)
    assert text1
    env.fake.pin("far question", vector_with_cosine(hash_vector(text1), 0.80, seed=3))
    await seed(env.engine, make_request(Q1))
    r = await look(env.engine, make_request("far question"))
    assert r.outcome == CacheOutcome.MISS
    assert not r.hit
    assert r.near_miss_similarity == pytest.approx(0.80, abs=1e-3)
    assert r.compat_mismatch is None
    assert r.keys is not None
    assert r.keys.exact_key == "x"
    assert r.keys.compat_hash
    assert (await env.engine.stats("t1"))["l2_misses"] == 1


async def test_other_model_is_refused_by_the_fingerprint(env: Env) -> None:
    await seed(env.engine, make_request())
    r = await look(env.engine, make_request(model="other-model"))
    assert r.outcome == CacheOutcome.MISS
    assert r.compat_mismatch == FINGERPRINT


async def test_another_tenant_never_sees_the_entry(env: Env) -> None:
    await seed(env.engine, make_request(), tenant="t1")
    r = await look(env.engine, make_request(), tenant="t2")
    assert r.outcome == CacheOutcome.MISS
    assert r.near_miss_similarity is None


async def test_a_second_engine_on_the_same_database_finds_the_entry(env: Env) -> None:
    await seed(env.engine, make_request())
    other = env.make_engine()  # simulated restart: empty FAISS, same SQLite
    try:
        r = await look(other, make_request())
        assert r.outcome == CacheOutcome.HIT_L2
    finally:
        other.close()


@pytest.mark.parametrize(
    ("request_kw", "inbound_kw", "reason"),
    [
        ({}, {"redaction_count": 1}, B.PII_OR_SECRET_PRESENT),
        ({"temperature": None}, {}, B.HIGH_TEMPERATURE),
        ({"tools": [{"type": "function"}]}, {}, B.TOOLS_PRESENT),
        ({"n": 2}, {}, B.N_GREATER_THAN_ONE),
    ],
)
async def test_ineligible_requests_bypass_before_any_embedding(
    env: Env, request_kw: dict[str, Any], inbound_kw: dict[str, Any], reason: B
) -> None:
    r = await look(env.engine, make_request(**request_kw), inbound=make_inbound(**inbound_kw))
    assert r.outcome == CacheOutcome.BYPASS
    assert r.bypass_reason == reason
    assert env.fake.calls == []
    assert (await env.engine.stats("t1"))["l2_bypasses"] == 1


async def test_disabled_cache_bypasses(env: Env) -> None:
    off_tenant = await look(env.engine, make_request(), ctx=make_ctx(cache_enabled=False))
    assert off_tenant.bypass_reason == B.CACHE_DISABLED
    off_global = env.make_engine(cache_enabled=False)
    try:
        r = await look(off_global, make_request())
        assert r.bypass_reason == B.CACHE_DISABLED
    finally:
        off_global.close()


@pytest.mark.parametrize("mode", ["bypass", "exact_only"])
async def test_client_opt_out_keeps_the_request_out_of_l2(env: Env, mode: str) -> None:
    request = make_request(fluxgate=FluxGateOptions(cache=mode))
    r = await look(env.engine, request)
    assert r.bypass_reason == B.CLIENT_OPT_OUT


async def test_no_text_to_embed_bypasses(env: Env, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(engine_module, "semantic_query_text", lambda *_a, **_k: None)
    r = await look(env.engine, make_request())
    assert r.bypass_reason == B.CACHE_DISABLED
    assert env.fake.calls == []


async def test_an_embedding_failure_fails_open(env: Env) -> None:
    broken = env.make_engine(embedder=BoomEmbedder())
    try:
        r = await look(broken, make_request())
        assert r.outcome == CacheOutcome.BYPASS
        assert r.bypass_reason == B.CACHE_ERROR
        stats = await broken.stats("t1")
        assert (stats["errors"], stats["l2_bypasses"]) == (1, 1)
    finally:
        broken.close()


async def test_a_semantic_entry_needs_its_text(env: Env) -> None:
    with pytest.raises(ValueError, match="semantic_query"):
        await env.engine.store_semantic_entry(new_entry("e1", semantic_query=None))


async def test_warm_up_and_owned_embedder_shutdown(env: Env) -> None:
    assert await env.engine.warm_up() >= 0.0
    assert env.fake.calls == ["warm up"]
    owned = TieredCacheEngine(make_settings(), env.conn, now_ms=lambda: NOW)
    owned.close()  # the real EmbeddingService was never loaded, so this is cheap
