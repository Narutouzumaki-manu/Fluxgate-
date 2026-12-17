"""Tests for the in-memory L1 LRU (M1-9 step 3)."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from cache.l1_memory import L1Entry, L1Memory, wall_clock_ms
from shared.contracts.openai_models import (
    ChatCompletionChoice,
    ChatCompletionResponse,
    ChatMessage,
)


def _response(text: str = "hi") -> ChatCompletionResponse:
    message = ChatMessage(role="assistant", content=text)
    choice = ChatCompletionChoice(index=0, message=message, finish_reason="stop")
    return ChatCompletionResponse(id="r1", created=0, model="m", choices=[choice])


def _entry(entry_id: str = "e1", size: int = 10, expires_at: int = 10_000) -> L1Entry:
    return L1Entry(entry_id, _response(), size, created_at=0, expires_at=expires_at)


class Clock:
    def __init__(self, now: int = 1_000) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


def _memory(clock: Clock | None = None, **caps: int) -> L1Memory:
    return L1Memory(now_ms=clock or Clock(), **caps)


def test_a_stored_entry_is_returned() -> None:
    memory = _memory()
    entry = _entry()
    assert memory.put("t1", "k1", entry) is True
    assert memory.get("t1", "k1") is entry
    assert memory.get("t1", "other") is None
    assert memory.get("t2", "k1") is None


def test_tenants_are_separate_even_with_the_same_key() -> None:
    memory = _memory()
    memory.put("t1", "k", _entry("a"))
    memory.put("t2", "k", _entry("b"))
    first, second = memory.get("t1", "k"), memory.get("t2", "k")
    assert first is not None
    assert first.entry_id == "a"
    assert second is not None
    assert second.entry_id == "b"
    assert memory.delete("t1", "k") is True
    assert memory.get("t1", "k") is None
    assert memory.get("t2", "k") is not None


def test_the_least_recently_used_entry_is_evicted_by_the_entry_cap() -> None:
    memory = _memory(max_entries=3)
    for key in ("k1", "k2", "k3"):
        memory.put("t1", key, _entry(key))
    assert memory.get("t1", "k1") is not None  # k1 is now the most recently used
    memory.put("t1", "k4", _entry("k4"))
    assert memory.get("t1", "k2") is None  # the oldest was evicted
    assert [memory.get("t1", k) is not None for k in ("k1", "k3", "k4")] == [True, True, True]
    assert memory.stats("t1") == (3, 30)


def test_the_byte_cap_evicts_until_everything_fits() -> None:
    memory = _memory(max_bytes=100)
    for key in ("k1", "k2", "k3"):
        memory.put("t1", key, _entry(key, size=40))
    assert memory.get("t1", "k1") is None
    assert memory.stats("t1") == (2, 80)
    memory.put("t1", "k4", _entry("k4", size=90))
    assert memory.stats("t1") == (1, 90)
    assert memory.get("t1", "k4") is not None


def test_the_caps_are_per_tenant() -> None:
    memory = _memory(max_entries=1)
    memory.put("t1", "k1", _entry())
    memory.put("t2", "k1", _entry())
    assert memory.get("t1", "k1") is not None
    assert memory.get("t2", "k1") is not None


def test_an_entry_larger_than_the_byte_cap_is_refused_and_removes_the_old_one() -> None:
    memory = _memory(max_bytes=50)
    memory.put("t1", "k", _entry("old", size=10))
    assert memory.put("t1", "k", _entry("huge", size=51)) is False
    assert memory.get("t1", "k") is None  # never serve the stale entry after a failed update
    assert memory.stats("t1") == (0, 0)
    assert memory.put("t1", "k", _entry("exact", size=50)) is True


def test_replacing_an_entry_updates_the_byte_count() -> None:
    memory = _memory()
    memory.put("t1", "k", _entry("a", size=10))
    memory.put("t1", "k", _entry("b", size=25))
    assert memory.stats("t1") == (1, 25)
    entry = memory.get("t1", "k")
    assert entry is not None
    assert entry.entry_id == "b"


def test_an_expired_entry_is_never_served_and_is_removed() -> None:
    clock = Clock(1_000)
    memory = _memory(clock)
    memory.put("t1", "k", _entry(expires_at=2_000))
    clock.now = 1_999
    assert memory.get("t1", "k") is not None
    clock.now = 2_000  # equal to expires_at counts as expired
    assert memory.get("t1", "k") is None
    assert memory.stats("t1") == (0, 0)


def test_delete_and_clear() -> None:
    memory = _memory()
    memory.put("t1", "a", _entry())
    memory.put("t1", "b", _entry())
    memory.put("t2", "a", _entry())
    assert memory.delete("t1", "a") is True
    assert memory.delete("t1", "a") is False
    assert memory.delete("nobody", "a") is False
    assert memory.clear_tenant("t1") == 1
    assert memory.clear_tenant("t1") == 0
    assert memory.stats("t1") == (0, 0)
    assert memory.get("t2", "a") is not None


def test_invalid_settings_and_sizes_are_rejected() -> None:
    with pytest.raises(ValueError, match="at least 1"):
        L1Memory(max_entries=0)
    with pytest.raises(ValueError, match="at least 1"):
        L1Memory(max_bytes=0)
    with pytest.raises(ValueError, match="negative"):
        _memory().put("t1", "k", _entry(size=-1))


def test_the_default_clock_is_the_wall_clock() -> None:
    assert abs(wall_clock_ms() - int(__import__("time").time() * 1000)) < 5_000
    memory = L1Memory()
    memory.put("t1", "k", L1Entry("e", _response(), 1, 0, wall_clock_ms() + 60_000))
    assert memory.get("t1", "k") is not None


OPS = st.lists(
    st.tuples(
        st.sampled_from(["a", "b"]),
        st.sampled_from(["k1", "k2", "k3", "k4", "k5"]),
        st.integers(1, 50),
    ),
    max_size=40,
)


@given(OPS)
def test_the_caps_always_hold_and_the_byte_count_is_exact(ops: list[tuple[str, str, int]]) -> None:
    memory = _memory(max_entries=3, max_bytes=100)
    sizes: dict[tuple[str, str], int] = {}
    for tenant, key, size in ops:
        memory.put(tenant, key, _entry(size=size))
        sizes[(tenant, key)] = size
    for tenant in ("a", "b"):
        entries, held = memory.stats(tenant)
        assert entries <= 3
        assert held <= 100
        present = [k for k in ("k1", "k2", "k3", "k4", "k5") if memory.get(tenant, k) is not None]
        assert len(present) == entries
        assert sum(sizes[(tenant, k)] for k in present) == held
