"""L2 lookup latency against PRD T-02 (M1-10 step 8). Run without coverage, plugged in:
uv run pytest tests/unit/cache/test_l2_perf.py -m perf -s -q
"""

from __future__ import annotations

import asyncio
import json
import os
import platform
from pathlib import Path

import numpy as np
import pytest

from cache.embedding import EMBED_DIM, EmbeddingService
from cache.engine import TieredCacheEngine
from cache.keys import semantic_query_text
from shared.contracts.cache import CacheKeys
from tests.unit.cache.db_helpers import open_migrated_db
from tests.unit.cache.test_engine_l2 import (
    make_ctx,
    make_inbound,
    make_request,
    make_settings,
    seed,
)

pytestmark = pytest.mark.perf

MODEL_DIR = Path(__file__).resolve().parents[3] / "models" / "all-MiniLM-L6-v2"
WARMUP = 20
QUERIES = 200
HARD_LIMIT_MS = 40.0  # 2x the 20 ms budget: above this, Gate 2 is blocked
TOPICS = ("tax", "visa", "bread", "python", "football", "loans", "gardens", "trains")


def pct(values: list[float], q: float) -> float:
    return float(np.percentile(np.asarray(values), q))


@pytest.mark.skipif(not MODEL_DIR.is_dir(), reason="MiniLM model folder missing")
@pytest.mark.parametrize("filler", [1_000, 10_000, 50_000])
async def test_l2_lookup_latency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, filler: int
) -> None:
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    conn = await open_migrated_db(tmp_path / "perf.db")
    settings = make_settings()
    embedder = EmbeddingService(MODEL_DIR, threads=settings.cpu_threads)
    engine = TieredCacheEngine(settings, conn, embedder=embedder)
    try:
        await engine.warm_up()
        rng = np.random.default_rng(7)
        matrix = rng.standard_normal((filler, EMBED_DIM)).astype(np.float32)
        matrix /= np.linalg.norm(matrix, axis=1, keepdims=True)
        # Filler goes straight into FAISS (no SQLite rows, so it can never be served).
        await engine._indexes.add_many("t1", list(range(10_000_000, 10_000_000 + filler)), matrix)
        for i in range(20):
            await seed(
                engine,
                make_request(f"how do I handle {TOPICS[i % 8]} question {i}"),
                entry_id=f"real{i}",
            )
        assert await engine._indexes.count("t1") == filler + 20

        ctx, inbound = make_ctx(), make_inbound()
        embed_ms: list[float] = []
        search_ms: list[float] = []
        total_ms: list[float] = []
        for i in range(WARMUP + QUERIES):
            request = make_request(f"please explain {TOPICS[i % 8]} rules, case number {i}")
            assert semantic_query_text(request, None)
            result = await engine.lookup_semantic(ctx, request, inbound, CacheKeys(exact_key="x"))
            assert result.bypass_reason is None  # a bypass would measure nothing
            if i >= WARMUP:
                embed_ms.append(result.embed_ms)
                search_ms.append(result.search_ms)
                total_ms.append(result.latency_ms)

        report = {
            "vectors_in_index": filler + 20,
            "queries": QUERIES,
            "embed_ms": {"p50": pct(embed_ms, 50), "p95": pct(embed_ms, 95)},
            "search_ms": {"p50": pct(search_ms, 50), "p95": pct(search_ms, 95)},
            "total_ms": {"p50": pct(total_ms, 50), "p95": pct(total_ms, 95)},
            "cpu": platform.processor(),
            "cpu_threads_setting": settings.cpu_threads,
            "os": platform.platform(),
            "python": platform.python_version(),
            "note": "synthetic filler vectors; real MiniLM for queries; one machine",
        }
        print("\nL2 lookup latency:", json.dumps(report, indent=2))
        out = os.environ.get("FLUXGATE_BENCH_OUT")
        if out:
            await asyncio.to_thread(
                Path(out).write_text,
                json.dumps(report, indent=2),
                encoding="utf-8",
            )
        assert pct(total_ms, 95) <= HARD_LIMIT_MS, "L2 lookup p95 is over 2x the T-02 budget"
    finally:
        engine.close()
        await conn.close()
