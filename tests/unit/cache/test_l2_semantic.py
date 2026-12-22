from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import aiosqlite
import pytest

from cache.faiss_index import FaissIndexes
from cache.l2_semantic import (
    ENTITY_GUARD,
    FINGERPRINT,
    MAX_TOKENS,
    L2Lookup,
    L2Result,
    l2_bypass_reason,
    request_max_tokens,
)
from cache.store import CacheStore
from cache.vectors import VectorStore
from shared.contracts.enums import CacheBypassReason, Decision, Severity
from shared.contracts.guardrails import GuardrailResult
from shared.contracts.openai_models import ChatCompletionRequest, ChatMessage
from tests.unit.cache.db_helpers import open_migrated_db
from tests.unit.cache.fake_embedder import FakeEmbedder, hash_vector, vector_with_cosine
from tests.unit.cache.l2_helpers import FAR, MODEL, add_vectored

NOW = 1_000_000


@dataclass
class Env:
    conn: aiosqlite.Connection
    store: CacheStore
    embedder: FakeEmbedder
    indexes: FaissIndexes
    vectors: VectorStore
    l2: L2Lookup = field(init=False)

    def __post_init__(self) -> None:
        self.l2 = self.build()

    def build(self, *, threshold: float = 0.92, top_k: int = 5) -> L2Lookup:
        return L2Lookup(
            self.embedder,
            self.indexes,
            self.vectors,
            self.store,
            threshold=threshold,
            top_k=top_k,
            now_ms=lambda: NOW,
        )

    def restart(self) -> None:
        self.indexes.close()
        self.indexes = FaissIndexes()
        self.vectors = VectorStore(self.conn, self.indexes, model_name=MODEL)
        self.l2 = self.build()


@pytest.fixture
async def env(tmp_path: Path) -> AsyncIterator[Env]:
    conn = await open_migrated_db(tmp_path / "l2.db")
    indexes = FaissIndexes()
    e = Env(
        conn,
        CacheStore(conn),
        FakeEmbedder(),
        indexes,
        VectorStore(conn, indexes, model_name=MODEL),
    )
    yield e
    e.indexes.close()
    await conn.close()


async def seed(
    e: Env, entry_id: str, text: str, tenant: str = "t1", compat: str = "c", **kw: Any
) -> int:
    kw.setdefault("semantic_query", text)
    return await add_vectored(
        e.store,
        e.vectors,
        entry_id,
        tenant,
        await e.embedder.embed(text),
        compat_hash=compat,
        **kw,
    )


async def look(
    e: Env,
    text: str,
    tenant: str = "t1",
    compat: str = "c",
    max_tokens: int | None = None,
    l2: L2Lookup | None = None,
) -> L2Result:
    return await (l2 or e.l2).lookup(tenant, text, compat, max_tokens)


# ---- hits -------------------------------------------------------------------
async def test_identical_text_is_a_hit_with_full_details(env: Env) -> None:
    await seed(env, "e1", "what is the capital of france")
    r = await look(env, "what is the capital of france")
    assert r.hit is not None
    assert r.hit.entry.entry_id == "e1"
    assert r.hit.similarity == pytest.approx(1.0, abs=1e-5)
    assert r.hit.age_seconds == NOW // 1000
    assert r.hit.ttl_remaining_seconds == (FAR - NOW) // 1000
    assert r.hit.entry.response.choices[0].message.content == "answer"
    assert r.near_miss_similarity is None
    assert r.compat_mismatch is None
    assert r.embed_ms >= 0
    assert r.search_ms >= 0


async def test_paraphrase_above_threshold_is_a_hit(env: Env) -> None:
    env.embedder.pin("para", vector_with_cosine(hash_vector("base"), 0.95, seed=2))
    await seed(env, "e1", "base")
    r = await look(env, "para")
    assert r.hit is not None
    assert r.hit.similarity == pytest.approx(0.95, abs=1e-3)


async def test_threshold_must_be_strictly_exceeded(env: Env) -> None:
    env.embedder.pin("q", vector_with_cosine(hash_vector("base"), 0.95, seed=2))
    await seed(env, "e1", "base")
    await env.vectors.load_tenant("t1")
    score = (await env.indexes.search("t1", await env.embedder.embed("q"), 1))[0][1]
    at = await look(env, "q", l2=env.build(threshold=score))
    assert at.hit is None
    assert at.near_miss_similarity == pytest.approx(score)
    below = await look(env, "q", l2=env.build(threshold=score - 1e-6))
    assert below.hit is not None


async def test_below_threshold_is_a_miss_with_a_near_miss_score(env: Env) -> None:
    env.embedder.pin("far", vector_with_cosine(hash_vector("base"), 0.80, seed=3))
    await seed(env, "e1", "base")
    r = await look(env, "far")
    assert r.hit is None
    assert r.compat_mismatch is None
    assert r.near_miss_similarity == pytest.approx(0.80, abs=1e-3)


async def test_empty_tenant_is_a_plain_miss(env: Env) -> None:
    r = await look(env, "anything")
    assert (r.hit, r.near_miss_similarity, r.compat_mismatch) == (None, None, None)


async def test_a_restart_does_not_change_the_answer(env: Env) -> None:
    await seed(env, "e1", "base")
    env.restart()
    r = await look(env, "base")
    assert r.hit is not None
    assert r.hit.entry.entry_id == "e1"


# ---- safety checks ----------------------------------------------------------
async def test_other_fingerprint_is_refused_but_next_candidate_can_still_hit(env: Env) -> None:
    env.embedder.pin("base-b", vector_with_cosine(hash_vector("base"), 0.95, seed=4))
    await seed(env, "a", "base", compat="c1")
    await seed(env, "b", "base-b", compat="c2")
    r = await look(env, "base", compat="c2")
    assert r.hit is not None
    assert r.hit.entry.entry_id == "b"
    assert r.compat_mismatch is None
    refused = await look(env, "base", compat="zzz")
    assert refused.hit is None
    assert refused.compat_mismatch == FINGERPRINT
    assert refused.near_miss_similarity == pytest.approx(1.0, abs=1e-5)


async def test_entity_guard_refuses_a_changed_number(env: Env) -> None:
    same = hash_vector("v")
    env.embedder.pin("page 2 summary", same)
    env.embedder.pin("page 3 summary", same)
    await seed(env, "e1", "page 2 summary")
    r = await look(env, "page 3 summary")
    assert r.hit is None
    assert r.compat_mismatch == ENTITY_GUARD


@pytest.mark.parametrize(
    ("limit", "hit"), [(10, False), (49, False), (50, True), (500, True), (None, True)]
)
async def test_max_tokens_must_fit_the_cached_answer(
    env: Env, limit: int | None, hit: bool
) -> None:
    await seed(env, "e1", "base", completion_tokens=50)
    r = await look(env, "base", max_tokens=limit)
    assert (r.hit is not None) is hit
    assert r.compat_mismatch == (None if hit else MAX_TOKENS)


@pytest.mark.parametrize(
    "kw",
    [{"expires_at": NOW}, {"l2_eligible": False}, {"semantic_query": None}],
    ids=["expired", "not-l2-eligible", "no-semantic-query"],
)
async def test_unusable_entries_are_skipped_silently(env: Env, kw: dict[str, Any]) -> None:
    await seed(env, "e1", "base", **kw)
    r = await look(env, "base")
    assert r.hit is None
    assert r.compat_mismatch is None
    assert r.near_miss_similarity == pytest.approx(1.0, abs=1e-5)


async def test_an_entry_of_another_tenant_inside_the_index_is_never_served(env: Env) -> None:
    foreign = await seed(env, "x1", "base", tenant="t2")
    await env.vectors.load_tenant("t1")
    await env.indexes.add("t1", foreign, await env.embedder.embed("base"))  # simulated corruption
    r = await look(env, "base", tenant="t1")
    assert r.hit is None
    assert r.near_miss_similarity == pytest.approx(1.0, abs=1e-5)


async def test_an_entry_deleted_after_indexing_is_skipped(env: Env) -> None:
    await seed(env, "e1", "base")
    assert (await look(env, "base")).hit is not None  # loads the index
    await env.store.delete("t1", "key-t1-e1")
    r = await look(env, "base")
    assert r.hit is None
    assert r.near_miss_similarity == pytest.approx(1.0, abs=1e-5)


async def test_a_response_failing_its_integrity_check_is_never_served(env: Env) -> None:
    await seed(env, "e1", "base")
    await env.conn.execute("UPDATE cache_entries SET response_json = '{}' WHERE id = 'e1'")
    await env.conn.commit()
    r = await look(env, "base")
    assert r.hit is None
    assert await env.store.count("t1") == 0  # the damaged entry was deleted


async def test_top_k_limits_how_many_candidates_are_examined(env: Env) -> None:
    first = hash_vector("v")
    env.embedder.pin("first", first)
    env.embedder.pin("second", vector_with_cosine(first, 0.95, seed=5))
    await seed(env, "a", "first", compat="x")
    await seed(env, "b", "second", compat="c")
    narrow = await look(env, "first", l2=env.build(top_k=1))
    assert narrow.hit is None
    assert narrow.compat_mismatch == FINGERPRINT
    wide = await look(env, "first", l2=env.build(top_k=2))
    assert wide.hit is not None
    assert wide.hit.entry.entry_id == "b"


# ---- request-level rules ----------------------------------------------------
def make_request(**kw: Any) -> ChatCompletionRequest:
    base: dict[str, Any] = {
        "model": "m",
        "messages": [ChatMessage(role="user", content="hi")],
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
        "policy_version": "v1",
    }
    return GuardrailResult(**{**base, **kw})


IMAGE = ChatMessage(
    role="user",
    content=[{"type": "text", "text": "hi"}, {"type": "image_url", "image_url": {"url": "x"}}],
)
TEXT_PARTS = ChatMessage(role="user", content=[{"type": "text", "text": "hi"}])
B = CacheBypassReason


@pytest.mark.parametrize(
    ("request_kw", "inbound_kw", "expected"),
    [
        ({}, {}, None),
        ({}, {"redaction_count": 2}, B.PII_OR_SECRET_PRESENT),
        ({}, {"decision": Decision.WARN}, B.GUARDRAIL_NOT_CLEAN),
        ({}, {"degraded": True}, B.GUARDRAIL_NOT_CLEAN),
        ({"tools": [{"type": "function"}]}, {}, B.TOOLS_PRESENT),
        ({"messages": [ChatMessage(role="tool", content="x")]}, {}, B.TOOLS_PRESENT),
        (
            {"messages": [ChatMessage(role="assistant", tool_calls=[{"id": "1"}])]},
            {},
            B.TOOLS_PRESENT,
        ),
        ({"messages": [IMAGE]}, {}, B.MULTIMODAL),
        ({"messages": [TEXT_PARTS]}, {}, None),
        ({"n": 2}, {}, B.N_GREATER_THAN_ONE),
        ({"n": 1}, {}, None),
        ({"temperature": None}, {}, B.HIGH_TEMPERATURE),
        ({"temperature": 0.9}, {}, B.HIGH_TEMPERATURE),
        ({"temperature": 0.5}, {}, None),
        ({"temperature": 0.0}, {}, None),
    ],
)
def test_bypass_reasons(
    request_kw: dict[str, Any], inbound_kw: dict[str, Any], expected: B | None
) -> None:
    got = l2_bypass_reason(
        make_request(**request_kw), make_inbound(**inbound_kw), max_temperature=0.5
    )
    assert got == expected


@pytest.mark.parametrize(
    ("kw", "expected"),
    [
        ({}, None),
        ({"max_tokens": 5}, 5),
        ({"max_completion_tokens": 7}, 7),
        ({"max_tokens": 5, "max_completion_tokens": 7}, 7),
    ],
)
def test_request_max_tokens(kw: dict[str, Any], expected: int | None) -> None:
    assert request_max_tokens(make_request(**kw)) == expected
