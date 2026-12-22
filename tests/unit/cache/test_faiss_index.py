from __future__ import annotations

import asyncio
from collections.abc import Iterator

import numpy as np
import pytest

from cache.embedding import EMBED_DIM
from cache.faiss_index import FaissIndexes
from tests.unit.cache.fake_embedder import hash_vector


def vec(name: str) -> np.ndarray:
    return hash_vector(name)


@pytest.fixture
def indexes() -> Iterator[FaissIndexes]:
    idx = FaissIndexes()
    yield idx
    idx.close()


async def test_search_on_unknown_or_empty_tenant_is_empty(indexes: FaissIndexes) -> None:
    assert await indexes.search("nobody", vec("q"), 5) == []
    await indexes.ensure_tenant("empty")
    assert await indexes.search("empty", vec("q"), 5) == []
    assert await indexes.count("empty") == 0


async def test_nearest_vector_is_first_and_scores_descend(indexes: FaissIndexes) -> None:
    for i in range(10):
        await indexes.add("t1", 100 + i, vec(f"doc{i}"))
    hits = await indexes.search("t1", vec("doc5"), 3)
    assert hits[0][0] == 105
    assert hits[0][1] == pytest.approx(1.0, abs=1e-5)
    assert len(hits) == 3
    assert [s for _, s in hits] == sorted((s for _, s in hits), reverse=True)


async def test_k_larger_than_count_returns_everything(indexes: FaissIndexes) -> None:
    await indexes.add_many("t1", [1, 2], np.stack([vec("a"), vec("b")]))
    assert len(await indexes.search("t1", vec("a"), 50)) == 2


async def test_tenants_are_isolated(indexes: FaissIndexes) -> None:
    same = vec("shared text")
    await indexes.add("a", 1, same)
    await indexes.add("b", 2, same)
    assert [i for i, _ in await indexes.search("a", same, 5)] == [1]
    assert [i for i, _ in await indexes.search("b", same, 5)] == [2]
    assert await indexes.search("c", same, 5) == []
    assert (await indexes.count("a"), await indexes.count("b")) == (1, 1)


async def test_remove(indexes: FaissIndexes) -> None:
    await indexes.add_many("t1", [1, 2], np.stack([vec("a"), vec("b")]))
    assert await indexes.remove("t1", [1]) == 1
    assert await indexes.remove("t1", [1]) == 0
    assert await indexes.remove("t1", []) == 0
    assert await indexes.remove("ghost", [1]) == 0
    assert [i for i, _ in await indexes.search("t1", vec("a"), 5)] == [2]


async def test_replace_swaps_the_vector_and_keeps_the_count(indexes: FaissIndexes) -> None:
    await indexes.add("t1", 7, vec("old"))
    await indexes.replace("t1", 7, vec("new"))
    assert await indexes.count("t1") == 1
    top_new = (await indexes.search("t1", vec("new"), 1))[0]
    top_old = (await indexes.search("t1", vec("old"), 1))[0]
    assert top_new[0] == 7
    assert top_new[1] == pytest.approx(1.0, abs=1e-5)
    assert top_old[1] < 0.5


async def test_replace_on_missing_id_or_tenant_just_adds(indexes: FaissIndexes) -> None:
    await indexes.replace("fresh", 3, vec("x"))
    assert await indexes.count("fresh") == 1


async def test_add_many_with_nothing_is_a_noop(indexes: FaissIndexes) -> None:
    await indexes.add_many("t1", [], np.zeros((0, EMBED_DIM), dtype=np.float32))
    assert not await indexes.is_loaded("t1")


async def test_loaded_ensure_and_drop(indexes: FaissIndexes) -> None:
    assert not await indexes.is_loaded("t1")
    await indexes.ensure_tenant("t1")
    assert await indexes.is_loaded("t1")
    await indexes.drop_tenant("t1")
    assert not await indexes.is_loaded("t1")
    await indexes.drop_tenant("t1")  # dropping twice is fine


async def test_bad_input_is_rejected(indexes: FaissIndexes) -> None:
    good = np.stack([vec("a")])
    with pytest.raises(ValueError, match="shape"):
        await indexes.add_many("t1", [1], np.zeros((1, 10), dtype=np.float32))
    with pytest.raises(ValueError, match="shape"):
        await indexes.add_many("t1", [1], np.zeros((2, 3, EMBED_DIM), dtype=np.float32))
    with pytest.raises(ValueError, match="same length"):
        await indexes.add_many("t1", [1, 2], good)
    nan_row = np.full((1, EMBED_DIM), np.nan, dtype=np.float32)
    with pytest.raises(ValueError, match="NaN"):
        await indexes.add_many("t1", [1], nan_row)
    with pytest.raises(ValueError, match="at least 1"):
        await indexes.search("t1", vec("a"), 0)
    with pytest.raises(ValueError, match="shape"):
        await indexes.search("t1", np.zeros(5), 1)
    assert not await indexes.is_loaded("t1")


async def test_concurrent_adds_and_searches_do_not_collide(indexes: FaissIndexes) -> None:
    async def adder(i: int) -> None:
        await indexes.add("t1", i, vec(f"v{i}"))

    async def searcher(i: int) -> list[tuple[int, float]]:
        return await indexes.search("t1", vec(f"v{i}"), 3)

    jobs = [adder(i) for i in range(50)] + [searcher(i) for i in range(50)]
    await asyncio.gather(*jobs)
    assert await indexes.count("t1") == 50
