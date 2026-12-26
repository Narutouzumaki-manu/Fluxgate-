from __future__ import annotations

from pathlib import Path

from cache.l1 import L1Cache
from cache.l1_memory import L1Memory
from cache.store import CacheStore
from tests.unit.cache.db_helpers import open_migrated_db
from tests.unit.cache.l2_helpers import new_entry


async def test_forget_drops_only_the_memory_copy(tmp_path: Path) -> None:
    conn = await open_migrated_db(tmp_path / "forget.db")
    try:
        l1 = L1Cache(CacheStore(conn), L1Memory())
        await l1.store(new_entry("e1", "t1", exact_key="k1"))
        await l1.store(new_entry("e2", "t1", exact_key="k2"))
        first = await l1.lookup("t1", "k1")
        assert first.hit is not None
        assert first.hit.source == "memory"
        l1.forget("t1", "k1")
        again = await l1.lookup("t1", "k1")
        assert again.hit is not None
        assert again.hit.source == "sqlite"  # the row is still there
        assert l1.forget_tenant("t1") == 2  # k1 was promoted back, plus k2
        assert l1.forget_tenant("t1") == 0
    finally:
        await conn.close()
