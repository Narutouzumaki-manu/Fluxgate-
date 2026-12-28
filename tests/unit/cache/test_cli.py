"""Tests for the cache command line (M1-12)."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import aiosqlite
import pytest
from click.testing import Result
from typer.testing import CliRunner

from cache import cli
from cache.cli import app
from cache.engine import TieredCacheEngine
from cache.keys import semantic_query_text
from shared.config import Settings
from shared.contracts.cache import CacheResult
from shared.contracts.enums import CacheOutcome
from tests.unit.cache.fake_embedder import FakeEmbedder, hash_vector, vector_with_cosine

ROOT = Path(__file__).resolve().parents[3]
MODEL_DIR = ROOT / "models" / "all-MiniLM-L6-v2"
runner = CliRunner()
BASE = "how do I reset my password"
PARA = "how can I reset my password"


class ClosableFake(FakeEmbedder):
    def close(self) -> None:
        pass


@pytest.fixture
def fake(monkeypatch: pytest.MonkeyPatch) -> ClosableFake:
    embedder = ClosableFake()

    def make_engine(conn: aiosqlite.Connection, settings: Settings) -> TieredCacheEngine:
        return TieredCacheEngine(settings, conn, embedder=embedder)

    monkeypatch.setattr(cli, "make_engine", make_engine)
    monkeypatch.setattr(cli, "make_embedder", lambda settings: embedder)
    return embedder


@pytest.fixture
def db(tmp_path: Path) -> str:
    return str(tmp_path / "cli.db")


def run(db: str, *args: str) -> Result:
    return runner.invoke(app, [*args, "--db", db])


def semantic_text(prompt: str) -> str:
    text = semantic_query_text(cli.build_request(prompt, "cli-model", 0.2, None), None)
    assert text is not None
    return text


def test_help_lists_the_commands() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    for name in ("store", "lookup", "stats", "sweep", "threshold-sweep"):
        assert name in result.output


def test_store_then_lookup_is_an_exact_hit(fake: ClosableFake, db: str) -> None:
    stored = run(db, "store", "--prompt", BASE, "--response", "use the reset link")
    assert "stored: yes" in stored.output
    result = run(db, "lookup", "--prompt", BASE)
    assert result.exit_code == 0
    assert "L1: hit_l1" in result.output
    assert "answer: use the reset link" in result.output
    assert "L2:" not in result.output


def test_a_paraphrase_is_a_semantic_hit(fake: ClosableFake, db: str) -> None:
    fake.pin(
        semantic_text(PARA), vector_with_cosine(hash_vector(semantic_text(BASE)), 0.95, seed=2)
    )
    run(db, "store", "--prompt", BASE, "--response", "use the reset link")
    result = run(db, "lookup", "--prompt", PARA)
    assert "L1: miss" in result.output
    assert "L2: hit_l2 similarity=0.95" in result.output
    assert "answer: use the reset link" in result.output


def test_another_tenant_misses_both_tiers(fake: ClosableFake, db: str) -> None:
    run(db, "store", "--tenant", "t1", "--prompt", BASE, "--response", "ok")
    result = run(db, "lookup", "--tenant", "t2", "--prompt", BASE)
    assert "L1: miss" in result.output
    assert "L2: miss" in result.output
    assert "answer:" not in result.output


def test_a_token_limit_below_the_stored_answer_is_refused(fake: ClosableFake, db: str) -> None:
    run(db, "store", "--prompt", BASE, "--response", "use the reset link now")
    result = run(db, "lookup", "--prompt", BASE, "--max-tokens", "2")
    assert "L2: miss" in result.output
    assert "mismatch=max_tokens" in result.output


def test_an_ineligible_store_lists_the_reasons(fake: ClosableFake, db: str) -> None:
    hot = run(db, "store", "--prompt", BASE, "--response", "ok", "--temperature", "1.5")
    assert "stored: no" in hot.output
    assert "high_temperature" in hot.output
    forged = run(db, "store", "--prompt", BASE, "--response", "see [[FG:EMAIL:1:ab12]]")
    assert "stored: no" in forged.output
    assert "response_not_clean" in forged.output


def test_stats_read_the_database_across_commands(fake: ClosableFake, db: str) -> None:
    run(db, "store", "--prompt", BASE, "--response", "ok")
    run(db, "lookup", "--prompt", BASE)
    result = run(db, "stats")
    assert "entries: 1" in result.output
    assert "vectors: 1" in result.output
    assert "l1_hits: 1" in result.output
    assert "l2_hits: 0" in result.output


def test_sweep_removes_only_expired_entries(fake: ClosableFake, db: str) -> None:
    run(db, "store", "--prompt", BASE, "--response", "ok", "--ttl", "5")
    assert "removed: 0" in run(db, "sweep").output
    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE cache_entries SET expires_at = 1")
    assert "removed: 1" in run(db, "sweep").output
    assert "entries: 0" in run(db, "stats").output


def write_pairs(tmp_path: Path, rows: list[object]) -> str:
    path = tmp_path / "pairs.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n\n", encoding="utf-8")
    return f"@{path}"


def test_threshold_sweep_counts_hits_and_false_hits(fake: ClosableFake, tmp_path: Path) -> None:
    safe_a, safe_b = "is it safe to eat this", "is it not safe to eat this"
    fake.pin(BASE, hash_vector("one"))
    fake.pin(PARA, vector_with_cosine(hash_vector("one"), 0.95, seed=2))
    fake.pin(safe_a, hash_vector("two"))
    fake.pin(safe_b, vector_with_cosine(hash_vector("two"), 0.97, seed=3))
    spec = write_pairs(
        tmp_path,
        [{"a": BASE, "b": PARA, "same": True}, {"a": safe_a, "b": safe_b, "same": False}],
    )
    args = ["threshold-sweep", "--pairs", spec, "--from", "0.90", "--to", "0.98", "--step", "0.02"]
    guarded = runner.invoke(app, args)
    assert guarded.exit_code == 0, guarded.output
    assert "pairs: 2 (same=1, different=1)  guard: on" in guarded.output
    assert "0.90  same=1/1 (1.000)  different=0/1 (0.000)" in guarded.output
    assert "0.94  same=1/1 (1.000)  different=0/1 (0.000)" in guarded.output
    assert "0.96  same=0/1 (0.000)  different=0/1 (0.000)" in guarded.output
    unguarded = runner.invoke(app, [*args, "--no-guard"])
    assert "guard: off" in unguarded.output
    assert "0.90  same=1/1 (1.000)  different=1/1 (1.000)" in unguarded.output
    assert "0.98  same=0/1 (0.000)  different=0/1 (0.000)" in unguarded.output


def test_threshold_sweep_with_only_one_kind_of_pair(fake: ClosableFake, tmp_path: Path) -> None:
    spec = write_pairs(tmp_path, [{"a": BASE, "b": BASE, "same": True}])
    result = runner.invoke(
        app, ["threshold-sweep", "--pairs", spec, "--from", "0.9", "--to", "0.9", "--step", "0.01"]
    )
    assert "0.90  same=1/1 (1.000)  different=n/a" in result.output


@pytest.mark.parametrize(
    "content",
    ["not json", '{"a": "x", "b": "y"}', '{"a": "x", "b": 3, "same": true}', "[1]", ""],
    ids=["bad-json", "missing-key", "wrong-type", "not-an-object", "empty"],
)
def test_threshold_sweep_rejects_bad_pairs(
    fake: ClosableFake, tmp_path: Path, content: str
) -> None:
    path = tmp_path / "bad.jsonl"
    path.write_text(content, encoding="utf-8")
    result = runner.invoke(app, ["threshold-sweep", "--pairs", f"@{path}"])
    assert result.exit_code == 2


@pytest.mark.parametrize(
    "extra", [["--step", "0"], ["--from", "0.9", "--to", "0.8"]], ids=["zero-step", "backwards"]
)
def test_threshold_sweep_rejects_bad_ranges(
    fake: ClosableFake, tmp_path: Path, extra: list[str]
) -> None:
    spec = write_pairs(tmp_path, [{"a": "x", "b": "y", "same": True}])
    result = runner.invoke(app, ["threshold-sweep", "--pairs", spec, *extra])
    assert result.exit_code == 2


def test_a_missing_pairs_file_is_a_usage_error(fake: ClosableFake) -> None:
    result = runner.invoke(app, ["threshold-sweep", "--pairs", "@no-such-file.jsonl"])
    assert result.exit_code == 2
    assert "cannot read" in result.output


def test_an_engine_error_is_reported_not_raised(monkeypatch: pytest.MonkeyPatch, db: str) -> None:
    def broken(conn: aiosqlite.Connection, settings: Settings) -> TieredCacheEngine:
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "make_engine", broken)
    result = run(db, "stats")
    assert result.exit_code == 2
    assert "error: RuntimeError: boom" in result.output


@pytest.mark.slow
@pytest.mark.skipif(not MODEL_DIR.is_dir(), reason="MiniLM model folder missing")
def test_the_gate_2_demo_with_the_real_model(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(ROOT)  # the model path in Settings is relative
    db = str(tmp_path / "real.db")
    question, paraphrase = "What is the capital of France?", "Which city is the capital of France?"
    assert "stored: yes" in run(db, "store", "--prompt", question, "--response", "Paris.").output
    exact = run(db, "lookup", "--prompt", question)
    paraphrased = run(db, "lookup", "--prompt", paraphrase)
    other = run(db, "lookup", "--tenant", "t2", "--prompt", question)
    print(paraphrased.output)
    assert "L1: hit_l1" in exact.output
    assert "L2: hit_l2" in paraphrased.output
    assert "L1: miss" in other.output
    assert "L2: miss" in other.output
    sweep = runner.invoke(
        app,
        [
            "threshold-sweep",
            "--pairs",
            f"@{_write_real_pairs(tmp_path)}",
            "--from",
            "0.80",
            "--to",
            "0.98",
            "--step",
            "0.06",
        ],
    )
    print(sweep.output)
    assert sweep.exit_code == 0


def _write_real_pairs(tmp_path: Path) -> Path:
    rows = [
        {
            "a": "What is the capital of France?",
            "b": "Which city is the capital of France?",
            "same": True,
        },
        {
            "a": "What is the capital of France?",
            "b": "How do I bake sourdough bread?",
            "same": False,
        },
    ]
    path = tmp_path / "real_pairs.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")
    return path


def test_threshold_sweep_accepts_pairs_given_inline(fake: ClosableFake) -> None:
    row = json.dumps({"a": BASE, "b": BASE, "same": True})
    result = runner.invoke(
        app, ["threshold-sweep", "--pairs", row, "--from", "0.9", "--to", "0.9", "--step", "0.01"]
    )
    assert result.exit_code == 0, result.output
    assert "same=1/1" in result.output


def test_answer_of_a_result_without_a_response_is_an_error() -> None:
    with pytest.raises(RuntimeError, match="does not contain a response"):
        cli._answer(CacheResult(outcome=CacheOutcome.MISS))
