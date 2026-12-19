"""In-memory L1 cache: a per-tenant LRU with entry and byte caps (M1-9 step 3).

Tenants are structurally separate. An expired entry is never served, whatever the sweeper
has done. The stored response must not be modified by callers; copy it before changing it.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass

from shared.contracts.openai_models import ChatCompletionResponse


def wall_clock_ms() -> int:
    return int(time.time() * 1000)


@dataclass(frozen=True, slots=True)
class L1Entry:
    entry_id: str
    response: ChatCompletionResponse
    size_bytes: int
    created_at: int  # unix ms
    expires_at: int  # unix ms


class L1Memory:
    def __init__(
        self,
        *,
        max_entries: int = 2000,
        max_bytes: int = 64 * 1024 * 1024,
        now_ms: Callable[[], int] = wall_clock_ms,
    ) -> None:
        if max_entries < 1 or max_bytes < 1:
            raise ValueError("max_entries and max_bytes must be at least 1")
        self._max_entries = max_entries
        self._max_bytes = max_bytes
        self._now_ms = now_ms
        self._tenants: dict[str, OrderedDict[str, L1Entry]] = {}
        self._bytes: dict[str, int] = {}

    def get(self, tenant_id: str, exact_key: str) -> L1Entry | None:
        entries = self._tenants.get(tenant_id)
        entry = None if entries is None else entries.get(exact_key)
        if entries is None or entry is None:
            return None
        if entry.expires_at <= self._now_ms():
            self._remove(tenant_id, exact_key)
            return None
        entries.move_to_end(exact_key)
        return entry

    def put(self, tenant_id: str, exact_key: str, entry: L1Entry) -> bool:
        """Store an entry, evicting the least recently used. False if it cannot fit at all."""
        if entry.size_bytes < 0:
            raise ValueError("size_bytes must not be negative")
        self._remove(tenant_id, exact_key)  # a replacement frees the old entry first
        if entry.size_bytes > self._max_bytes:
            return False
        entries = self._tenants.setdefault(tenant_id, OrderedDict())
        entries[exact_key] = entry
        self._bytes[tenant_id] = self._bytes.get(tenant_id, 0) + entry.size_bytes
        while len(entries) > self._max_entries or self._bytes[tenant_id] > self._max_bytes:
            self._remove(tenant_id, next(iter(entries)))
        return True

    def delete(self, tenant_id: str, exact_key: str) -> bool:
        return self._remove(tenant_id, exact_key)

    def clear_tenant(self, tenant_id: str) -> int:
        entries = self._tenants.pop(tenant_id, None)
        self._bytes.pop(tenant_id, None)
        return 0 if entries is None else len(entries)

    def stats(self, tenant_id: str) -> tuple[int, int]:
        """(entries, bytes) held for a tenant."""
        entries = self._tenants.get(tenant_id)
        if entries is None:
            return (0, 0)
        return (len(entries), self._bytes[tenant_id])

    def _remove(self, tenant_id: str, exact_key: str) -> bool:
        entries = self._tenants.get(tenant_id)
        if entries is None:
            return False
        entry = entries.pop(exact_key, None)
        if entry is None:
            return False
        self._bytes[tenant_id] -= entry.size_bytes
        if not entries:
            del self._tenants[tenant_id]
            del self._bytes[tenant_id]
        return True
