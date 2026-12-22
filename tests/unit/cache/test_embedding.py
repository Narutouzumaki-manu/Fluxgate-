from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import numpy as np
import pytest

from cache.embedding import EMBED_DIM, MODEL_NAME, EmbeddingError, EmbeddingService, Vector
from tests.unit.cache.fake_embedder import FakeEmbedder, hash_vector, vector_with_cosine

Transform = Callable[[Vector], Vector]
MakeService = Callable[..., tuple[EmbeddingService, list[tuple[Path, int]]]]


class StubModel:
    def __init__(self, transform: Transform | None = None) -> None:
        self.calls = 0
        self.kwargs: dict[str, Any] = {}
        self.threads: set[str] = set()
        self._transform = transform

    def encode(self, sentences: list[str], **kwargs: Any) -> Vector:
        self.calls += 1
        self.kwargs = kwargs
        self.threads.add(threading.current_thread().name)
        matrix = np.stack([hash_vector(s) for s in sentences]).astype(np.float32)
        return self._transform(matrix) if self._transform else matrix


@pytest.fixture
def make_service() -> Iterator[MakeService]:
    created: list[EmbeddingService] = []

    def factory(
        model: StubModel, *, threads: int = 2, memo_size: int = 1024
    ) -> tuple[EmbeddingService, list[tuple[Path, int]]]:
        loads: list[tuple[Path, int]] = []

        def loader(path: Path, n: int) -> StubModel:
            loads.append((path, n))
            return model

        svc = EmbeddingService(
            Path("fake-model"), threads=threads, memo_size=memo_size, loader=loader
        )
        created.append(svc)
        return svc, loads

    yield factory
    for svc in created:
        svc.close()


async def test_vector_is_float32_unit_384_and_read_only(make_service: MakeService) -> None:
    svc, _ = make_service(StubModel())
    vec = await svc.embed("hello world")
    assert vec.shape == (EMBED_DIM,)
    assert vec.dtype == np.float32
    assert abs(float(np.linalg.norm(vec)) - 1.0) < 1e-5
    assert not vec.flags.writeable
    assert svc.dim == EMBED_DIM
    assert svc.model_name == MODEL_NAME


async def test_same_text_gives_same_vector_across_services(make_service: MakeService) -> None:
    a, _ = make_service(StubModel())
    b, _ = make_service(StubModel())
    va, vb = await a.embed("same text"), await b.embed("same text")
    assert float(va @ vb) >= 0.9999


async def test_model_called_with_normalize_and_loaded_once(make_service: MakeService) -> None:
    model = StubModel()
    svc, loads = make_service(model, threads=3)
    for text in ("a", "b", "c"):
        await svc.embed(text)
    assert loads == [(Path("fake-model"), 3)]
    assert model.kwargs["normalize_embeddings"] is True


async def test_memo_hit_skips_the_model(make_service: MakeService) -> None:
    model = StubModel()
    svc, _ = make_service(model)
    first = await svc.embed("repeat me")
    second = await svc.embed("repeat me")
    assert model.calls == 1
    assert second is first
    assert (svc.memo_hits, svc.memo_misses) == (1, 1)


async def test_memo_evicts_least_recently_used(make_service: MakeService) -> None:
    model = StubModel()
    svc, _ = make_service(model, memo_size=2)
    await svc.embed("a")
    await svc.embed("b")
    await svc.embed("a")  # touch a -> b is now the oldest
    await svc.embed("c")  # evicts b
    assert model.calls == 3
    await svc.embed("a")  # still memoized
    assert model.calls == 3
    await svc.embed("b")  # was evicted -> recomputed
    assert model.calls == 4


@pytest.mark.parametrize(
    "transform",
    [
        lambda m: m[:, :10],  # wrong dimension
        lambda m: np.where(np.arange(m.shape[1]) == 0, np.nan, m),  # NaN
        lambda m: m * 2.0,  # not unit length
    ],
    ids=["wrong-dim", "nan", "not-unit"],
)
async def test_bad_model_output_raises_and_is_not_memoized(
    make_service: MakeService, transform: Transform
) -> None:
    model = StubModel(transform)
    svc, _ = make_service(model)
    with pytest.raises(EmbeddingError):
        await svc.embed("x")
    with pytest.raises(EmbeddingError):
        await svc.embed("x")
    assert model.calls == 2  # retried, not served from the memo


async def test_encoding_runs_only_on_the_bounded_pool(make_service: MakeService) -> None:
    model = StubModel()
    svc, _ = make_service(model, threads=2)
    await asyncio.gather(*(svc.embed(f"text {i}") for i in range(30)))
    assert 1 <= len(model.threads) <= 2
    assert all(name.startswith("embed") for name in model.threads)


async def test_warm_up_returns_milliseconds(make_service: MakeService) -> None:
    svc, _ = make_service(StubModel())
    assert await svc.warm_up() >= 0.0


async def test_fake_embedder_overrides_and_calls() -> None:
    pinned = hash_vector("pinned")
    fake = FakeEmbedder({"q": pinned})
    assert await fake.embed("q") is pinned
    assert float(await fake.embed("other") @ hash_vector("other")) > 0.9999
    assert fake.calls == ["q", "other"]


@pytest.mark.parametrize("cosine", [-0.2, 0.5, 0.9199, 0.9201])
def test_vector_with_cosine_is_accurate(cosine: float) -> None:
    base = hash_vector("base")
    vec = vector_with_cosine(base, cosine, seed=3)
    assert abs(float(base @ vec) - cosine) < 1e-5
    assert abs(float(np.linalg.norm(vec)) - 1.0) < 1e-5


MODEL_DIR = Path(__file__).resolve().parents[3] / "models" / "all-MiniLM-L6-v2"


@pytest.mark.slow
@pytest.mark.skipif(not MODEL_DIR.is_dir(), reason="MiniLM model folder missing")
async def test_real_model_end_to_end(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    svc = EmbeddingService(MODEL_DIR, threads=2)
    try:
        q = "What is the capital of France?"
        para = "Which city is the capital of France?"
        other = "How do I bake sourdough bread?"
        v_q, v_q2 = await svc.embed(q), await svc.embed(q)
        assert v_q.shape == (EMBED_DIM,)
        assert float(v_q @ v_q2) >= 0.9999
        v_para, v_other = await svc.embed(para), await svc.embed(other)
        sim_para, sim_other = float(v_q @ v_para), float(v_q @ v_other)
        print(f"paraphrase cosine {sim_para:.3f}, unrelated cosine {sim_other:.3f}")
        assert sim_para > sim_other
        long_vec = await svc.embed(" ".join(["word"] * 5000))  # truncated by the model
        assert long_vec.shape == (EMBED_DIM,)
    finally:
        svc.close()
