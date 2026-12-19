"""Cost of computing cache keys (M1-9). Informational; runs only with -m perf."""

from __future__ import annotations

import statistics
import time

import pytest

from cache.keys import compat_hash, make_exact_key
from shared.contracts.openai_models import ChatCompletionRequest

SENTENCE = "The committee met on Monday and reviewed the quarterly figures in detail. "


def _request(chars: int) -> ChatCompletionRequest:
    text = (SENTENCE * (chars // len(SENTENCE) + 1))[:chars]
    return ChatCompletionRequest.model_validate(
        {
            "model": "m",
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": "You are a helpful assistant."},
                {"role": "user", "content": text},
            ],
        }
    )


def _line(name: str, values: list[float]) -> str:
    ordered = sorted(values)
    p95 = ordered[int(len(ordered) * 0.95)]
    return f"{name}: p50 {statistics.median(values):.3f} ms, p95 {p95:.3f} ms"


@pytest.mark.perf
def test_key_cost_by_prompt_size(capsys: pytest.CaptureFixture[str]) -> None:
    lines = []
    for chars in (2_000, 32_000, 120_000):
        request = _request(chars)
        make_exact_key(request, "t1", "pv")  # warm-up, not counted
        exact_times: list[float] = []
        compat_times: list[float] = []
        for _ in range(200):
            started = time.perf_counter()
            make_exact_key(request, "t1", "pv")
            exact_times.append((time.perf_counter() - started) * 1000)
            started = time.perf_counter()
            compat_hash(request, "t1", "pv")
            compat_times.append((time.perf_counter() - started) * 1000)
        exact_line = _line("exact key", exact_times)
        compat_line = _line("compat hash", compat_times)
        lines.append(f"{chars:>7} chars | {exact_line} | {compat_line}")
    with capsys.disabled():
        print("\nKey cost (200 runs each, one machine, no coverage):")
        print("\n".join(lines))
