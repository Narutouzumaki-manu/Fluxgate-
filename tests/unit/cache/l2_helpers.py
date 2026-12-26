"""Helpers for L2 tests: build entries, vectors and read raw rows."""

from __future__ import annotations

from typing import Any

import aiosqlite

from cache.embedding import Vector
from cache.store import CacheStore, NewEntry
from cache.vectors import VectorStore
from shared.contracts.openai_models import (
    ChatCompletionChoice,
    ChatCompletionResponse,
    ChatCompletionUsage,
    ChatMessage,
)
from tests.unit.cache.fake_embedder import FakeEmbedder

FAR = 10**13
MODEL = FakeEmbedder.model_name


def make_response(text: str = "answer", completion_tokens: int = 5) -> ChatCompletionResponse:
    return ChatCompletionResponse(
        id="chatcmpl-test",
        created=1,
        model="m",
        choices=[
            ChatCompletionChoice(
                index=0,
                message=ChatMessage(role="assistant", content=text),
                finish_reason="stop",
            )
        ],
        usage=ChatCompletionUsage(
            prompt_tokens=3,
            completion_tokens=completion_tokens,
            total_tokens=3 + completion_tokens,
        ),
    )


def new_entry(
    entry_id: str,
    tenant_id: str = "t1",
    *,
    exact_key: str | None = None,
    compat_hash: str = "c",
    semantic_query: str | None = "q",
    l2_eligible: bool = True,
    expires_at: int = FAR,
    created_at: int = 0,
    completion_tokens: int = 5,
    model_requested: str = "m",
    model_served: str = "m",
) -> NewEntry:
    return NewEntry(
        entry_id=entry_id,
        tenant_id=tenant_id,
        exact_key=exact_key or f"key-{tenant_id}-{entry_id}",
        compat_hash=compat_hash,
        policy_version="pv",
        model_requested=model_requested,
        model_served=model_served,
        response=make_response(completion_tokens=completion_tokens),
        created_at=created_at,
        expires_at=expires_at,
        semantic_query=semantic_query,
        completion_tokens=completion_tokens,
        l2_eligible=l2_eligible,
    )


async def put_entry(store: CacheStore, entry_id: str, tenant_id: str = "t1", **kw: Any) -> str:
    stored = await store.put(new_entry(entry_id, tenant_id, **kw))
    return stored.entry_id


async def add_vectored(
    store: CacheStore,
    vectors: VectorStore,
    entry_id: str,
    tenant_id: str,
    vector: Vector,
    **kw: Any,
) -> int:
    """Store an entry and its vector; returns the vec_id."""
    stored_id = await put_entry(store, entry_id, tenant_id, **kw)
    return await vectors.put(stored_id, tenant_id, vector)


async def fetch(
    conn: aiosqlite.Connection, sql: str, params: tuple[Any, ...] = ()
) -> list[tuple[Any, ...]]:
    cursor = await conn.execute(sql, params)
    rows = await cursor.fetchall()
    await cursor.close()
    return [tuple(r) for r in rows]
