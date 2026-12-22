"""Deterministic fake embedder and exact-cosine vector builder for tests."""

from __future__ import annotations

import hashlib
import math

import numpy as np
from numpy.typing import NDArray

from cache.embedding import EMBED_DIM, Vector


def _unit(values: NDArray[np.float64]) -> Vector:
    vec = np.asarray(values, dtype=np.float64)
    vec = vec / np.linalg.norm(vec)
    out = vec.astype(np.float32)
    out.setflags(write=False)
    return out


def hash_vector(text: str) -> Vector:
    """Same text -> same unit vector. Different texts are nearly orthogonal."""
    seed = int.from_bytes(hashlib.sha256(text.encode("utf-8")).digest()[:8], "big")
    return _unit(np.random.default_rng(seed).standard_normal(EMBED_DIM))


def vector_with_cosine(base: Vector, cosine: float, seed: int = 0) -> Vector:
    """A unit vector whose cosine with `base` is `cosine` (to about 1e-6)."""
    other = np.random.default_rng(seed).standard_normal(EMBED_DIM)
    other = other - float(other @ base) * base.astype(np.float64)
    other = other / np.linalg.norm(other)
    mixed = cosine * base.astype(np.float64) + math.sqrt(1.0 - cosine**2) * other
    return _unit(mixed)


class FakeEmbedder:
    """Implements TextEmbedder. `overrides` pins exact vectors for chosen texts."""

    dim = EMBED_DIM
    model_name = "fake-embedder-v1"

    def __init__(self, overrides: dict[str, Vector] | None = None) -> None:
        self._overrides = dict(overrides or {})
        self.calls: list[str] = []

    def pin(self, text: str, vector: Vector) -> None:
        """Make `text` embed to exactly `vector` from now on."""
        self._overrides[text] = vector

    async def embed(self, text: str) -> Vector:
        self.calls.append(text)
        if text in self._overrides:
            return self._overrides[text]
        return hash_vector(text)
