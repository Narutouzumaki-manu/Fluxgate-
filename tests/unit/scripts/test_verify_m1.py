"""Tests for the pure helpers and the check logic of scripts/verify_m1.py (M1-12)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import typer

SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "verify_m1.py"

STATS = """
tests/security/test_l2_tenant_isolation.py::TestL2TenantIsolation::runTest:

  - during generate phase (14.30 seconds):
    - Typical runtimes: ~ 19-71 ms, of which ~ 0-4 ms in data generation
    - 300 passing, 0 failing, and 8 invalid test cases
    - Events:
      * 66.88%, Retried draw from sampled_from([Rule(function=restart)]) to satisfy filter

  - Stopped because settings.max_examples=300

tests/unit/x.py::test_other:

  - during reuse phase (0.00 seconds):
    - 2 passing, 0 failing, and 0 invalid test cases

  - during generate phase (0.10 seconds):
    - 120 passing, 1 failing, and 0 invalid test cases
"""


@pytest.fixture(scope="module")
def vm() -> ModuleType:
    spec = importlib.util.spec_from_file_location("verify_m1", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["verify_m1"] = module
    spec.loader.exec_module(module)
    return module


def test_hypothesis_counts_use_the_generate_phase_only(vm: ModuleType) -> None:
    counts = vm.parse_hypothesis_counts(STATS)
    assert counts == {
        "tests/security/test_l2_tenant_isolation.py::TestL2TenantIsolation::runTest": 300,
        "tests/unit/x.py::test_other": 120,
    }
    assert vm.parse_hypothesis_counts("no statistics here") == {}


def test_pytest_summary_takes_the_last_summary_line(vm: ModuleType) -> None:
    assert (
        vm.pytest_summary("....\n12 passed, 2 skipped in 3.20s\n")
        == "12 passed, 2 skipped in 3.20s"
    )
    assert vm.pytest_summary("= 1 failed, 3 passed in 0.5s =") == "1 failed, 3 passed in 0.5s"
    assert vm.pytest_summary("nothing") == "no pytest summary found"


def test_evidence_keeps_number_lines_once_and_respects_the_limit(vm: ModuleType) -> None:
    text = (
        "noise\nbenign   n=100 any-hit=  0\nbenign   n=100 any-hit=  0\n"
        "recall 0.99 FPR 0.01\nmore noise\n"
    )
    assert vm.extract_evidence(text) == ["benign   n=100 any-hit=  0", "recall 0.99 FPR 0.01"]
    assert vm.extract_evidence(text, limit=1) == ["benign   n=100 any-hit=  0"]
    assert vm.extract_evidence("x" * 300 + " recall") == []


def test_percentiles_and_verdicts(vm: ModuleType) -> None:
    assert vm.percentiles([1, 2, 3, 4, 5])["p50"] == 3.0
    assert vm.percentiles([5.0])["p95"] == 5.0
    with pytest.raises(ValueError, match="no timings"):
        vm.percentiles([])
    assert vm.verdict(2.0, 2.0) == "MET"
    assert vm.verdict(2.01, 2.0) == "MISSED"


def test_parse_only(vm: ModuleType) -> None:
    assert vm.parse_only(None, vm.ALL_IDS) == list(vm.ALL_IDS)
    assert vm.parse_only("v7, V1", vm.ALL_IDS) == ["V1", "V7"]
    for bad in ("V99", "", " , "):
        with pytest.raises(typer.BadParameter):
            vm.parse_only(bad, vm.ALL_IDS)


def test_benign_text_has_the_exact_length_and_is_ascii(vm: ModuleType) -> None:
    for n in (1, 100, 2000, 32000):
        text = vm.benign_text(n)
        assert len(text) == n
        assert text.isascii()


def test_l2_rows_and_the_gate_limit(vm: ModuleType) -> None:
    data: dict[str, Any] = {
        "vectors_in_index": 1020,
        "queries": 200,
        "embed_ms": {"p50": 10.9, "p95": 12.5},
        "search_ms": {"p50": 2.5, "p95": 3.5},
        "total_ms": {"p50": 13.9, "p95": 15.6},
    }
    rows = vm.l2_rows(data)
    assert [r["verdict"] for r in rows] == ["MET", "MISSED", "MET"]
    assert rows[0]["stage"] == "L2 lookup, 1,020 vectors: embed"
    assert not vm.l2_over_limit(data)
    data["total_ms"]["p95"] = 41.0
    assert vm.l2_over_limit(data)


def test_a_missing_test_file_is_missing_not_skipped(vm: ModuleType) -> None:
    result = vm.run_pytest_check(vm.PytestCheck("VX", "demo", ("tests/security/no_such_file.py",)))
    assert result.status == "MISSING"
    assert "no_such_file.py" in result.detail
    assert vm.is_failing([result])


def write_property_test(tmp_path: Path, examples: int) -> str:
    path = tmp_path / "test_prop.py"
    path.write_text(
        "from hypothesis import given, settings\n"
        "from hypothesis import strategies as st\n\n\n"
        f"@settings(max_examples={examples}, deadline=None)\n"
        "@given(st.integers())\n"
        "def test_prop(x):\n"
        "    assert x == x\n",
        encoding="utf-8",
    )
    return path.name


def test_too_few_hypothesis_examples_fail_the_check(
    vm: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vm, "ROOT", tmp_path)
    spec = vm.PytestCheck("VX", "demo", (write_property_test(tmp_path, 10),), min_examples=50)
    result = vm.run_pytest_check(spec)
    assert result.status == "FAIL"
    assert "fewer than 50 examples" in result.detail


def test_enough_hypothesis_examples_pass_and_can_be_recorded(
    vm: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vm, "ROOT", tmp_path)
    path = write_property_test(tmp_path, 60)
    passed = vm.run_pytest_check(vm.PytestCheck("VX", "demo", (path,), min_examples=50))
    assert passed.status == "PASS"
    assert "fewest examples 60" in passed.detail
    recorded = vm.run_pytest_check(
        vm.PytestCheck("VX", "demo", (path,), record=True, show_output=True)
    )
    assert recorded.status == "RECORDED"
    assert recorded.evidence == ["(these tests printed no recall or false-positive numbers)"]


def test_a_failing_test_is_a_failure_with_its_output(
    vm: ModuleType, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(vm, "ROOT", tmp_path)
    path = tmp_path / "test_bad.py"
    path.write_text("def test_bad():\n    assert False\n", encoding="utf-8")
    result = vm.run_pytest_check(vm.PytestCheck("VX", "demo", (path.name,)))
    assert result.status == "FAIL"
    assert any("assert" in line for line in result.evidence)


def test_report_logic_and_markdown(vm: ModuleType) -> None:
    ok = vm.CheckResult("V1", "contracts", "PASS", "5 passed")
    bad = vm.CheckResult("V10", "redos", "MISSING", "missing test files: x|y")
    timing = vm.CheckResult(
        "V12",
        "bench",
        "PASS",
        "ok",
        metrics=[
            {
                "stage": "s",
                "n": 3,
                "p50_ms": 1.0,
                "p95_ms": 2.0,
                "budget_p95_ms": None,
                "verdict": "recorded",
                "note": "caf\u00e9",
            }
        ],
        evidence=["caf\u00e9"],
    )
    env = {"commit": "abc1234", "tree_dirty": True}
    failed = vm.build_report([ok, bad, timing], env, complete=True)
    assert failed["result"] == "FAILED: V10"
    assert failed["all_pass"] is False
    partial = vm.build_report([ok], env, complete=False)
    assert partial["result"].startswith("PARTIAL RUN")
    assert partial["all_pass"] is False
    good = vm.build_report([ok, timing], env, complete=True)
    assert good["result"] == "ALL CHECKS PASS"
    assert good["all_pass"] is True
    markdown = vm.render_markdown(failed)
    assert markdown.isascii()
    assert "| V10 | MISSING |" in markdown
    assert "WARNING: the working tree had uncommitted changes" in markdown
    assert "V12 measurements" in markdown


def test_run_command_allows_only_known_markers_and_repository_paths(vm: ModuleType) -> None:
    base = [sys.executable, "-m", "pytest", "-q", "--tb=short", "-m"]
    for bad in (
        [*base, "slow", "tests/contract"],
        [*base, "perf", str(SCRIPT)],  # absolute path
        [*base, "perf", "../outside.py"],
        [*base, "perf", "-x"],
        [*base, "perf"],  # no test paths
    ):
        with pytest.raises(ValueError, match=r".+"):
            vm.run_command(bad)


def test_a_crashing_check_becomes_a_failure(
    vm: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    def boom(spec: object) -> None:
        raise RuntimeError("boom")

    def boom12() -> None:
        raise RuntimeError("boom12")

    monkeypatch.setattr(vm, "run_pytest_check", boom)
    monkeypatch.setattr(vm, "run_v12", boom12)
    specs = {s.id: s for s in vm.PYTEST_CHECKS}
    one = vm.run_check("V1", specs)
    twelve = vm.run_check("V12", specs)
    assert one.status == "FAIL"
    assert "RuntimeError: boom" in one.detail
    assert twelve.status == "FAIL"
    assert twelve.description == vm.V12_DESCRIPTION
    assert vm.is_failing([one, twelve])
