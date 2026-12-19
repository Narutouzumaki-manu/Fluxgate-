"""Open a real, migrated SQLite database for cache tests."""

from __future__ import annotations

from pathlib import Path

import aiosqlite

from shared.db.connection import open_db

MIGRATIONS = Path(__file__).resolve().parents[3] / "shared" / "db" / "migrations"


async def open_migrated_db(
    path: Path, tenants: tuple[str, ...] = ("t1", "t2")
) -> aiosqlite.Connection:
    conn = await open_db(path)
    for sql_file in sorted(MIGRATIONS.glob("000[0-2]_*.sql")):
        await conn.executescript(sql_file.read_text(encoding="utf-8"))
    for tenant in tenants:
        await conn.execute(
            "INSERT INTO tenants (id, name, created_at, updated_at) VALUES (?, ?, 0, 0)",
            (tenant, tenant),
        )
    await conn.commit()
    return conn
