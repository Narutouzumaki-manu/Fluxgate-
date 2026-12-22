"""Tenant isolation for the L2 cache, as a stateful property test (PRD C-04, V7)."""

from __future__ import annotations

import asyncio
import hashlib
import tempfile
from collections.abc import Coroutine
from pathlib import Path
from typing import Any, TypeVar

import pytest
from hypothesis import HealthCheck, settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, rule

from cache.faiss_index import FaissIndexes
from cache.l2_semantic import L2Lookup
from cache.store import CacheStore
from cache.vectors import VectorStore
from tests.unit.cache.db_helpers import open_migrated_db
from tests.unit.cache.fake_embedder import FakeEmbedder, hash_vector, vector_with_cosine
from tests.unit.cache.l2_helpers import MODEL, new_entry

pytestmark = pytest.mark.security

T = TypeVar("T")
TENANTS = ("t1", "t2", "t3")
TEXTS = ("alpha", "beta", "gamma", "alpha-para")
NOW = 1_000_000


class IsolationMachine(RuleBasedStateMachine):
    def __init__(self) -> None:
        super().__init__()
        self.loop = asyncio.new_event_loop()
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.embedder = FakeEmbedder(
            {"alpha-para": vector_with_cosine(hash_vector("alpha"), 0.97, seed=1)}
        )
        self.owner: dict[str, str] = {}  # entry id -> tenant that stored it
        self.entry_of: dict[tuple[str, str], str] = {}  # (tenant, text) -> entry id
        self.counter = 0
        self.conn = self.run(open_migrated_db(Path(self.tmp.name) / "iso.db", TENANTS))
        self.store = CacheStore(self.conn)
        self._build()

    def run(self, coro: Coroutine[Any, Any, T]) -> T:
        return self.loop.run_until_complete(coro)

    def _build(self) -> None:
        self.indexes = FaissIndexes()
        self.vectors = VectorStore(self.conn, self.indexes, model_name=MODEL)
        self.l2 = L2Lookup(
            self.embedder,
            self.indexes,
            self.vectors,
            self.store,
            threshold=0.92,
            top_k=5,
            now_ms=lambda: NOW,
        )

    async def _store(self, tenant: str, text: str, entry_id: str) -> str:
        key = hashlib.sha256(f"{tenant}|{text}".encode()).hexdigest()
        stored = await self.store.put(
            new_entry(entry_id, tenant, exact_key=key, semantic_query=text)
        )
        await self.vectors.put(stored.entry_id, tenant, await self.embedder.embed(text))
        return stored.entry_id

    @rule(tenant=st.sampled_from(TENANTS), text=st.sampled_from(TEXTS))
    def store_entry(self, tenant: str, text: str) -> None:
        self.counter += 1
        entry_id = self.run(self._store(tenant, text, f"e{self.counter}"))
        self.owner[entry_id] = tenant
        self.entry_of[(tenant, text)] = entry_id

    @rule(tenant=st.sampled_from(TENANTS), text=st.sampled_from(TEXTS))
    def lookup(self, tenant: str, text: str) -> None:
        result = self.run(self.l2.lookup(tenant, text, "c", None))
        if result.hit is not None:
            assert self.owner[result.hit.entry.entry_id] == tenant
        expected = self.entry_of.get((tenant, text))
        if expected is not None:
            assert result.hit is not None
            assert result.hit.entry.entry_id == expected

    @rule()
    def restart(self) -> None:
        self.indexes.close()
        self._build()

    @invariant()
    def vector_rows_match_their_entries(self) -> None:
        async def check() -> int:
            cursor = await self.conn.execute(
                "SELECT COUNT(*) FROM cache_vectors v JOIN cache_entries e ON e.id = v.entry_id "
                "WHERE v.tenant_id != e.tenant_id"
            )
            row = list(await cursor.fetchall())
            await cursor.close()
            return int(row[0][0])

        assert self.run(check()) == 0

    def teardown(self) -> None:
        self.indexes.close()
        self.run(self.conn.close())
        self.loop.close()
        self.tmp.cleanup()


TestL2TenantIsolation = IsolationMachine.TestCase
TestL2TenantIsolation.settings = settings(
    max_examples=300,
    stateful_step_count=20,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow],
)
