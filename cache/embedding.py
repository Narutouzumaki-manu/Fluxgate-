"""Local text embeddings for the L2 semantic cache (TRD A7.4)."""

from __future__ import annotations

import asyncio
import hashlib
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Protocol

import numpy as np
from numpy.typing import NDArray

EMBED_DIM = 384
MODEL_NAME = "sentence-transformers/all-MiniLM-L6-v2@8b3219a92973c328a8e22fadcfa821b5dc75636a"
MEMO_SIZE = 1024
_NORM_TOLERANCE = 1e-3

Vector = NDArray[np.float32]
ModelLoader = Callable[[Path, int], Any]


class EmbeddingError(Exception):
    """The model failed or returned an unusable vector."""


class TextEmbedder(Protocol):
    dim: int
    model_name: str

    async def embed(self, text: str) -> Vector: ...


def _load_sentence_transformer(model_path: Path, threads: int) -> Any:  # pragma: no cover
    # Covered by the slow real-model test (deselected in the CI-style run).
    if not model_path.is_dir():
        raise EmbeddingError(f"embedding model folder not found: {model_path}")
    import torch
    from sentence_transformers import SentenceTransformer

    torch.set_num_threads(threads)
    return SentenceTransformer(str(model_path), device="cpu")


class EmbeddingService:
    """MiniLM on CPU: one load, bounded thread pool, memo LRU of read-only vectors."""

    def __init__(
        self,
        model_path: Path,
        *,
        threads: int,
        memo_size: int = MEMO_SIZE,
        loader: ModelLoader | None = None,
    ) -> None:
        self.dim = EMBED_DIM
        self.model_name = MODEL_NAME
        self.memo_hits = 0
        self.memo_misses = 0
        self._model_path = model_path
        self._threads = threads
        self._loader: ModelLoader = loader or _load_sentence_transformer
        self._model: Any = None
        self._load_lock = threading.Lock()
        self._pool = ThreadPoolExecutor(max_workers=threads, thread_name_prefix="embed")
        self._memo: OrderedDict[str, Vector] = OrderedDict()
        self._memo_size = memo_size

    def close(self) -> None:
        self._pool.shutdown(wait=True)

    def _ensure_loaded(self) -> Any:
        with self._load_lock:
            if self._model is None:
                self._model = self._loader(self._model_path, self._threads)
            return self._model

    def _encode(self, text: str) -> Vector:
        model = self._ensure_loaded()
        raw = model.encode(
            [text],
            normalize_embeddings=True,
            convert_to_numpy=True,
            show_progress_bar=False,
        )
        vec = np.array(raw[0], dtype=np.float32)  # np.array copies
        if vec.shape != (EMBED_DIM,) or not bool(np.all(np.isfinite(vec))):
            raise EmbeddingError("embedding has the wrong shape or non-finite values")
        if abs(float(np.linalg.norm(vec)) - 1.0) > _NORM_TOLERANCE:
            raise EmbeddingError("embedding is not unit length")
        vec.setflags(write=False)
        return vec

    async def embed(self, text: str) -> Vector:
        key = hashlib.sha256(text.encode("utf-8", errors="surrogatepass")).hexdigest()
        cached = self._memo.get(key)
        if cached is not None:
            self._memo.move_to_end(key)
            self.memo_hits += 1
            return cached
        self.memo_misses += 1
        loop = asyncio.get_running_loop()
        vec = await loop.run_in_executor(self._pool, self._encode, text)
        self._memo[key] = vec
        if len(self._memo) > self._memo_size:
            self._memo.popitem(last=False)
        return vec

    async def warm_up(self) -> float:
        """Load the model and embed one dummy text; returns milliseconds (for /readyz)."""
        start = time.perf_counter()
        await self.embed("warm up")
        return (time.perf_counter() - start) * 1000.0
