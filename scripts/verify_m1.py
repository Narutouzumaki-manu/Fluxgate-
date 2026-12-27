"""Gate 2 acceptance runner for Member 1: checks V1 to V12 (Testing Guide 2.5).

Run from the repo root, plugged in, with nothing heavy running:

    uv run python scripts/verify_m1.py --cpu-name "Intel Core i5-11400H" --plugged-in

- V1 to V11 run the existing pytest files in a subprocess. A missing test file is MISSING (a
  failure), never a skip.
- V4 and V7 also read the Hypothesis statistics and fail if a property ran too few examples.
- V5 and V6 are RECORDED, not gated (PRD S-05 and S-07 are known misses); the numbers the tests
  print are kept in the report.
- V12 runs the L2 latency test (no coverage) and times four more stages in this process.

It writes verify_m1_report.json and verify_m1_report.md (hardware, commit, dirty flag, commands)
and exits with 1 if any check fails. A partial run (--only) never claims "all pass".
All numbers are synthetic data from this repository's own generators on one machine.
"""

import asyncio
import datetime
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Annotated, Any

import numpy as np
import typer

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cache.cli import open_cli_db  # noqa: E402
from cache.engine import TieredCacheEngine  # noqa: E402
from cache.keys import make_exact_key  # noqa: E402
from cache.store import NewEntry  # noqa: E402
from guardrails import build_guardrail_engine  # noqa: E402
from shared.config import Settings  # noqa: E402
from shared.contracts.context import RequestContext, TenantContext  # noqa: E402
from shared.contracts.enums import CacheOutcome  # noqa: E402
from shared.contracts.openai_models import (  # noqa: E402
    ChatCompletionChoice,
    ChatCompletionRequest,
    ChatCompletionResponse,
    ChatMessage,
)
from shared.ids import new_ulid  # noqa: E402

app = typer.Typer(
    name="verify_m1",
    help="Gate 2 acceptance runner for Member 1 (V1-V12).",
    add_completion=False,
)

PASS, FAIL, RECORDED, MISSING = "PASS", "FAIL", "RECORDED", "MISSING"
FAILING = frozenset({FAIL, MISSING})
PYTEST_FILTER = "not perf and not live"
ALLOWED_MARKERS = frozenset({PYTEST_FILTER, "perf"})
POLICIES = ROOT / "config" / "policies"
L2_SIZES = (1000, 10000, 50000)
L2_HARD_LIMIT_MS = 40.0  # 2x the 20 ms budget: above this, Gate 2 is blocked
ALL_IDS = tuple(f"V{n}" for n in range(1, 13))
V12_DESCRIPTION = "Micro-benchmarks against the Blueprint latency budgets"
SENTENCES = (
    "The quarterly report explains how the warehouse team schedules deliveries.",
    "Please summarize the main steps for resetting a forgotten login.",
    "Customers asked whether the new tariff changes the shipping time to coastal cities.",
    "The meeting notes describe three options for reorganizing the support rota.",
    "Explain in simple words why the bridge design needs two independent supports.",
    "A short guide to composting kitchen waste is attached to this message.",
)


@dataclass
class CheckResult:
    id: str
    description: str
    status: str
    detail: str = ""
    elapsed_s: float = 0.0
    commands: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    metrics: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class PytestCheck:
    id: str
    description: str
    paths: tuple[str, ...]
    record: bool = False  # RECORDED instead of PASS when the tests pass
    show_output: bool = False  # run with -s and keep the lines that carry numbers
    min_examples: int | None = None  # Hypothesis examples every property test must run


def _files(base: str, *names: str) -> tuple[str, ...]:
    return tuple(f"{base}/{name}" for name in names)


G = "tests/unit/guardrails"
C = "tests/unit/cache"
S = "tests/security"
PYTEST_CHECKS: tuple[PytestCheck, ...] = (
    PytestCheck("V1", "Contract conformance (real engines vs protocol suite)", ("tests/contract",)),
    PytestCheck(
        "V2",
        "PII golden sets and false-positive corpus",
        _files(
            G,
            "test_pii_corpus.py",
            "test_pii_aadhaar_pan.py",
            "test_pii_cards.py",
            "test_pii_detectors.py",
            "test_pii_validators.py",
        ),
        show_output=True,
    ),
    PytestCheck(
        "V3",
        "Secret canaries and corpus",
        _files(
            G,
            "test_secrets_corpus.py",
            "test_secrets_patterns.py",
            "test_secrets_contextual.py",
            "test_secrets_entropy.py",
        ),
        show_output=True,
    ),
    PytestCheck(
        "V4",
        "Stream split-invariance and no-leak (Hypothesis, >= 500 examples each)",
        _files(
            G,
            "test_stream_redactor.py",
            "test_stream_corpus.py",
            "test_stream_cap.py",
            "test_stream_findings.py",
            "test_stream_policy.py",
            "test_stream_step3.py",
        ),
        min_examples=500,
    ),
    PytestCheck(
        "V5",
        "Injection attack corpus (recall and FPR recorded, not gated)",
        _files(
            G,
            "test_injection_corpus.py",
            "test_injection_heldout.py",
            "test_injection_report.py",
            "test_injection_rules.py",
            "test_injection_scanner.py",
            "test_injection_scorer.py",
        ),
        record=True,
        show_output=True,
    ),
    PytestCheck(
        "V6",
        "Indirect injection in planted documents (recorded, not gated)",
        _files(
            G,
            "test_injection_context_dev.py",
            "test_injection_context_dev_classic.py",
            "test_injection_context_fresh.py",
            "test_injection_context_heldout.py",
            "test_injection_context_rules_dev.py",
            "test_injection_context_scan.py",
            "test_injection_context_scanner.py",
        ),
        record=True,
        show_output=True,
    ),
    PytestCheck(
        "V7",
        "Tenant isolation stateful test (>= 300 examples)",
        (f"{S}/test_l2_tenant_isolation.py",),
        min_examples=300,
    ),
    PytestCheck(
        "V8",
        "Cache eligibility and poisoning suites",
        (f"{C}/test_eligibility.py", f"{C}/test_poisoning.py", f"{S}/test_cache_poisoning.py"),
    ),
    PytestCheck(
        "V9",
        "TTL, eviction, invalidation and persistence",
        _files(
            C,
            "test_engine_store.py",
            "test_engine_invalidate.py",
            "test_vectors.py",
            "test_store_maintenance.py",
            "test_purge.py",
            "test_store.py",
            "test_l1.py",
            "test_l1_memory.py",
        ),
    ),
    PytestCheck(
        "V10",
        "ReDoS adversarial suite (1 MB inputs, each under 250 ms)",
        (f"{S}/test_redos.py",),
    ),
    PytestCheck(
        "V11",
        "Log-leak canary (no canary in logs, exceptions or the database)",
        (f"{S}/test_no_secret_in_logs.py",),
    ),
)


# ---- pure helpers (unit-tested) ------------------------------------------------------
_TEST_HEADER = re.compile(r"^(\S+::\S+):\s*$")
_PASSING = re.compile(r"(\d+) passing")
_SUMMARY = re.compile(r"\d+ (?:passed|failed|error|skipped)")
_EVIDENCE = re.compile(
    r"\bn\s*=\s*\d+|recall|FPR|false.positive|any-hit|precision|medium\+", re.IGNORECASE
)


def parse_hypothesis_counts(text: str) -> dict[str, int]:
    """Examples that passed in the generate phase, per property test."""
    counts: dict[str, int] = {}
    current: str | None = None
    in_generate = False
    for raw in text.splitlines():
        line = raw.strip()
        header = _TEST_HEADER.match(line)
        if header:
            current, in_generate = header.group(1), False
            continue
        if current is None:
            continue
        if "during " in line and " phase" in line:
            in_generate = "generate phase" in line
            continue
        if in_generate:
            found = _PASSING.search(line)
            if found:
                counts[current] = int(found.group(1))
                in_generate = False
    return counts


def pytest_summary(text: str) -> str:
    lines = [ln.strip(" =") for ln in text.splitlines() if _SUMMARY.search(ln)]
    return lines[-1] if lines else "no pytest summary found"


def extract_evidence(text: str, limit: int = 60) -> list[str]:
    seen: dict[str, None] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if line and len(line) <= 220 and _EVIDENCE.search(line):
            seen.setdefault(line, None)
            if len(seen) >= limit:
                break
    return list(seen)


def percentiles(values: Sequence[float]) -> dict[str, float]:
    if not values:
        raise ValueError("no timings to summarise")
    arr = np.asarray(values, dtype=float)
    return {"p50": float(np.percentile(arr, 50)), "p95": float(np.percentile(arr, 95))}


def verdict(p95: float, budget: float) -> str:
    return "MET" if p95 <= budget else "MISSED"


def parse_only(value: str | None, known: Sequence[str]) -> list[str]:
    if value is None:
        return list(known)
    wanted = [v.strip().upper() for v in value.split(",") if v.strip()]
    unknown = [v for v in wanted if v not in known]
    if not wanted or unknown:
        raise typer.BadParameter(f"unknown check ids: {', '.join(unknown) or value!r}")
    return [k for k in known if k in wanted]


def is_failing(results: Sequence[CheckResult]) -> bool:
    return any(r.status in FAILING for r in results)


def benign_text(chars: int) -> str:
    parts: list[str] = []
    total = i = 0
    while total < chars:
        sentence = SENTENCES[i % len(SENTENCES)]
        parts.append(sentence)
        total += len(sentence) + 1
        i += 1
    return " ".join(parts)[:chars]


def l2_rows(data: dict[str, Any]) -> list[dict[str, Any]]:
    label = f"L2 lookup, {data['vectors_in_index']:,} vectors"
    rows = []
    for key, name, budget in (
        ("embed_ms", "embed", 14.0),
        ("search_ms", "search", 3.0),
        ("total_ms", "total", 20.0),
    ):
        p = data[key]
        rows.append(
            {
                "stage": f"{label}: {name}",
                "n": data["queries"],
                "p50_ms": round(p["p50"], 4),
                "p95_ms": round(p["p95"], 4),
                "budget_p95_ms": budget,
                "verdict": verdict(p["p95"], budget),
                "note": "T-02, miss path, real MiniLM, synthetic filler vectors",
            }
        )
    return rows


def l2_over_limit(data: dict[str, Any]) -> bool:
    return bool(data["total_ms"]["p95"] > L2_HARD_LIMIT_MS)


def _row(stage: str, times: Sequence[float], budget: float | None, note: str) -> dict[str, Any]:
    p = percentiles(times)
    return {
        "stage": stage,
        "n": len(times),
        "p50_ms": round(p["p50"], 4),
        "p95_ms": round(p["p95"], 4),
        "budget_p95_ms": budget,
        "verdict": "recorded" if budget is None else verdict(p["p95"], budget),
        "note": note,
    }


# ---- running things ------------------------------------------------------------------
def run_command(
    cmd: Sequence[str], extra_env: dict[str, str] | None = None
) -> tuple[int, str, str, float]:
    # Accept only the fixed pytest invocation and repository-relative test paths.
    head = (sys.executable, "-m", "pytest", "-q", "--tb=short", "-m")
    if (
        len(cmd) <= len(head) + 1
        or tuple(cmd[: len(head)]) != head
        or cmd[len(head)] not in ALLOWED_MARKERS
    ):
        raise ValueError("run_command only permits the fixed pytest invocation")
    prefix = tuple(cmd[: len(head) + 1])
    args = cmd[len(prefix) :]
    options: list[str] = []
    while args and args[0] in ("--hypothesis-show-statistics", "-s"):
        options.append(args[0])
        args = args[1:]
    if len(options) != len(set(options)) or not args:
        raise ValueError("run_command requires valid pytest options and test paths")
    for arg in args:
        path = Path(arg.split("::", 1)[0])  # a node id is file::test; check only the file part
        if (
            path.is_absolute()
            or arg.startswith("-")
            or not (ROOT / path).resolve().is_relative_to(ROOT)
        ):
            raise ValueError("pytest paths must be relative to the repository root")
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "HF_HUB_OFFLINE": "1", **(extra_env or {})}
    started = time.monotonic()
    proc = subprocess.run(  # noqa: S603
        [*prefix, *options, *args],
        shell=False,
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr, time.monotonic() - started


def _tail(text: str, count: int) -> list[str]:
    return [ln for ln in text.splitlines() if ln.strip()][-count:]


def run_pytest_check(spec: PytestCheck) -> CheckResult:
    missing = [p for p in spec.paths if not (ROOT / p).exists()]
    if missing:
        return CheckResult(
            spec.id, spec.description, MISSING, "missing test files: " + ", ".join(missing)
        )
    cmd = [sys.executable, "-m", "pytest", "-q", "--tb=short", "-m", PYTEST_FILTER]
    if spec.min_examples is not None:
        cmd.append("--hypothesis-show-statistics")
    if spec.show_output:
        cmd.append("-s")
    cmd.extend(spec.paths)
    extra = {"FLUXGATE_HYPOTHESIS_EXAMPLES": str(spec.min_examples)} if spec.min_examples else None
    code, out, err, seconds = run_command(cmd, extra)
    result = CheckResult(
        spec.id,
        spec.description,
        PASS if code == 0 else FAIL,
        pytest_summary(out),
        seconds,
        [" ".join(cmd)],
    )
    if code != 0:
        result.evidence.extend(_tail(out + "\n" + err, 30))
        return result
    if spec.min_examples is not None:
        counts = parse_hypothesis_counts(out)
        low = {name: n for name, n in counts.items() if n < spec.min_examples}
        if not counts:
            result.status = FAIL
            result.detail += (
                f"; no Hypothesis statistics found, cannot confirm {spec.min_examples} examples"
            )
        elif low:
            result.status = FAIL
            short = ", ".join(f"{name.split('::')[-1]}={n}" for name, n in sorted(low.items()))
            result.detail += f"; fewer than {spec.min_examples} examples: {short}"
        else:
            result.detail += (
                f"; {len(counts)} property tests, fewest examples {min(counts.values())} "
                f"(needs >= {spec.min_examples})"
            )
    if spec.show_output:
        found = extract_evidence(out)
        result.evidence.extend(
            found or ["(these tests printed no recall or false-positive numbers)"]
        )
    if spec.record and result.status == PASS:
        result.status = RECORDED
    return result


# ---- V12 -----------------------------------------------------------------------------
def _ctx() -> RequestContext:
    tenant = TenantContext(tenant_id="t1", key_id="bench", key_prefix="fgx-bench")
    return RequestContext(request_id="req_BENCH", tenant=tenant, received_at_unix_ms=0)


def _request(text: str, **kw: Any) -> ChatCompletionRequest:
    return ChatCompletionRequest(
        model="bench", messages=[ChatMessage(role="user", content=text)], **kw
    )


def _guardrails() -> Any:
    return build_guardrail_engine(Settings(_env_file=None, policies_dir=POLICIES))


async def _time_guardrails(chars: int, runs: int, warmup: int) -> list[float]:
    engine = _guardrails()
    ctx, request = _ctx(), _request(benign_text(chars))
    times: list[float] = []
    for i in range(warmup + runs):
        started = time.perf_counter()
        result = await engine.inspect_inbound(ctx, request)
        elapsed = (time.perf_counter() - started) * 1000.0
        if result.degraded:
            raise RuntimeError(
                f"guardrails degraded at {chars} chars (deadline?); nothing measured"
            )
        if i >= warmup:
            times.append(elapsed)
    return times


async def _time_stream(pieces: int, size: int, warmup: int) -> tuple[list[float], int, int]:
    engine = _guardrails()
    ctx = _ctx()
    inbound = await engine.inspect_inbound(ctx, _request("stream benchmark"))
    redactor = engine.new_stream_redactor(ctx, inbound)
    text = benign_text(pieces * size)
    times: list[float] = []
    fed = emitted = 0
    for i in range(pieces):
        piece = text[i * size : (i + 1) * size]
        started = time.perf_counter()
        out = redactor.feed(piece)
        elapsed = (time.perf_counter() - started) * 1000.0
        fed += len(piece)
        emitted += len(out)
        if i >= warmup:
            times.append(elapsed)
    redactor.flush()
    return times, fed, emitted


async def _time_l1(chars: int, runs: int, warmup: int) -> list[float]:
    version = "bench-v1"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        conn = await open_cli_db(Path(tmp) / "l1.db", ("t1",))
        engine = TieredCacheEngine(Settings(_env_file=None), conn)
        try:
            request = _request(benign_text(chars), temperature=0.9)
            now = int(time.time() * 1000)
            response = ChatCompletionResponse(
                id="chatcmpl-bench",
                created=1,
                model="bench",
                choices=[
                    ChatCompletionChoice(
                        index=0,
                        message=ChatMessage(role="assistant", content="ok"),
                        finish_reason="stop",
                    )
                ],
            )
            await engine.l1.store(
                NewEntry(
                    entry_id=new_ulid(),
                    tenant_id="t1",
                    exact_key=make_exact_key(request, "t1", version),
                    compat_hash="",
                    policy_version=version,
                    model_requested="bench",
                    model_served="bench",
                    response=response,
                    created_at=now,
                    expires_at=now + 3_600_000,
                )
            )
            ctx = _ctx()
            times: list[float] = []
            for i in range(warmup + runs):
                started = time.perf_counter()
                result = await engine.lookup_exact(ctx, request, version)
                elapsed = (time.perf_counter() - started) * 1000.0
                if result.outcome != CacheOutcome.HIT_L1:
                    raise RuntimeError("the L1 benchmark did not hit; nothing measured")
                if i >= warmup:
                    times.append(elapsed)
            return times
        finally:
            engine.close()
            await conn.close()


async def _inprocess_rows() -> list[dict[str, Any]]:
    rows = [
        _row(
            "guardrails inbound, 2,000 chars", await _time_guardrails(2000, 100, 10), 15.0, "T-03"
        ),
        _row(
            "guardrails inbound, 32,000 chars",
            await _time_guardrails(32000, 30, 3),
            40.0,
            "T-03 for large prompts (about 8k tokens at 4 chars per token; no tokenizer used)",
        ),
    ]
    times, fed, emitted = await _time_stream(520, 20, 20)
    rows.append(
        _row(
            "stream redactor, 20-char pieces",
            times,
            0.5,
            f"T-04; {fed - emitted} of {fed} characters were still held back "
            "before the final flush",
        )
    )
    rows.append(
        _row("L1 lookup hit, 2,000 chars", await _time_l1(2000, 300, 30), 2.0, "T-01, memory hit")
    )
    return rows


def run_v12() -> CheckResult:
    started = time.monotonic()
    commands: list[str] = []
    metrics: list[dict[str, Any]] = []
    problems: list[str] = []
    for size in L2_SIZES:
        node = f"tests/unit/cache/test_l2_perf.py::test_l2_lookup_latency[{size}]"
        cmd = [sys.executable, "-m", "pytest", "-q", "--tb=short", "-m", "perf", node]
        commands.append("FLUXGATE_BENCH_OUT=<file> " + " ".join(cmd))
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            out_file = Path(tmp) / "l2.json"
            code, out, _err, _ = run_command(cmd, {"FLUXGATE_BENCH_OUT": str(out_file)})
            if not out_file.exists():
                problems.append(
                    f"L2 latency not measured for {size:,} filler vectors: {pytest_summary(out)}"
                )
                continue
            data = json.loads(out_file.read_text(encoding="utf-8"))
        metrics.extend(l2_rows(data))
        if code != 0 or l2_over_limit(data):
            problems.append(
                f"L2 total p95 {data['total_ms']['p95']:.1f} ms is over {L2_HARD_LIMIT_MS:.0f} ms "
                f"at {data['vectors_in_index']:,} vectors (blocks Gate 2)"
            )
    commands.append("in-process: guardrails inbound, stream redactor, L1 lookup")
    try:
        metrics.extend(asyncio.run(_inprocess_rows()))
    except Exception as exc:
        problems.append(f"in-process benchmarks failed: {type(exc).__name__}: {exc}")
    met = sum(1 for m in metrics if m["verdict"] == "MET")
    missed = sum(1 for m in metrics if m["verdict"] == "MISSED")
    detail = (
        f"{met} MET, {missed} MISSED of {len(metrics)} measured stages "
        f"(informational, except L2 total p95 > {L2_HARD_LIMIT_MS:.0f} ms)"
    )
    return CheckResult(
        "V12",
        V12_DESCRIPTION,
        FAIL if problems else PASS,
        detail,
        time.monotonic() - started,
        commands,
        problems,
        metrics,
    )


# ---- report --------------------------------------------------------------------------
def _git(*args: str) -> str | None:
    git = shutil.which("git")
    if git is None:
        return None
    proc = subprocess.run([git, *args], cwd=ROOT, capture_output=True, text=True, check=False)  # noqa: S603
    return proc.stdout.strip() if proc.returncode == 0 else None


def environment(cpu_name: str, plugged_in: bool, note: str) -> dict[str, Any]:
    status = _git("status", "--porcelain", "--untracked-files=no")
    lock = ROOT / "uv.lock"
    return {
        "commit": _git("rev-parse", "--short", "HEAD") or "unknown",
        "tree_dirty": None if status is None else bool(status),
        "uv_lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest()[:16]
        if lock.exists()
        else None,
        "cpu_name_operator": cpu_name or "not given",
        "processor": platform.processor(),
        "logical_cpus": os.cpu_count(),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "plugged_in_operator_stated": plugged_in,
        "note": note,
    }


def build_report(
    results: Sequence[CheckResult], env: dict[str, Any], *, complete: bool
) -> dict[str, Any]:
    failing = [r.id for r in results if r.status in FAILING]
    if not complete:
        text = "PARTIAL RUN (not a Gate 2 result)" + (
            f"; failing: {', '.join(failing)}" if failing else ""
        )
    elif failing:
        text = "FAILED: " + ", ".join(failing)
    else:
        text = "ALL CHECKS PASS"
    return {
        "schema": 1,
        "timestamp": datetime.datetime.now(datetime.UTC).isoformat(timespec="seconds"),
        "result": text,
        "complete": complete,
        "all_pass": complete and not failing,
        "environment": env,
        "checks": [asdict(r) for r in results],
    }


def _cell(text: str) -> str:
    return text.replace("|", "/").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    env = report["environment"]
    lines = [
        "# verify_m1 report",
        "",
        f"**Result: {report['result']}**",
        "",
        f"Generated: {report['timestamp']}",
        "",
    ]
    lines += ["## Environment", ""] + [f"- {key}: {value}" for key, value in env.items()]
    if env.get("tree_dirty"):
        lines += [
            "",
            "WARNING: the working tree had uncommitted changes; numbers may not match the commit.",
        ]
    lines += ["", "## Checks", "", "| ID | Status | Check | Detail |", "|---|---|---|---|"]
    for c in report["checks"]:
        lines.append(
            f"| {c['id']} | {c['status']} | {_cell(c['description'])} | {_cell(c['detail'])} |"
        )
    for c in report["checks"]:
        if c["metrics"]:
            lines += ["", f"## {c['id']} measurements", ""]
            lines += [
                "| Stage | n | p50 ms | p95 ms | budget p95 ms | verdict | note |",
                "|---|---|---|---|---|---|---|",
            ]
            for m in c["metrics"]:
                budget = "-" if m["budget_p95_ms"] is None else m["budget_p95_ms"]
                lines.append(
                    f"| {_cell(m['stage'])} | {m['n']} | {m['p50_ms']} | {m['p95_ms']} | {budget} "
                    f"| {m['verdict']} | {_cell(m['note'])} |"
                )
        if c["commands"] or c["evidence"]:
            lines += ["", f"## {c['id']} evidence", ""]
            lines += [f"Command: `{cmd}`" for cmd in c["commands"]]
            if c["evidence"]:
                lines += ["", "```", *c["evidence"], "```"]
    lines += [
        "",
        "## Limits of this report",
        "",
        "- Synthetic data from this repository's own generators, one machine, one run. "
        "Detection and",
        "  similarity numbers are scores on those samples, not general rates or guarantees.",
        "- RECORDED means the tests ran and printed numbers; no target "
        "was applied (PRD S-05, S-07).",
        "- Plugged-in state and CPU name are stated by the operator, not detected.",
        "- Timings run without coverage. Stage timings use short, benign synthetic text.",
        "- A MISSING check has no test file yet; it counts as a failure.",
    ]
    return "\n".join(lines).encode("ascii", errors="replace").decode("ascii") + "\n"


def run_check(check_id: str, specs: dict[str, PytestCheck]) -> CheckResult:
    """Run one check; a crash becomes a FAIL so the report is still written."""
    description = V12_DESCRIPTION if check_id == "V12" else specs[check_id].description
    try:
        return run_v12() if check_id == "V12" else run_pytest_check(specs[check_id])
    except Exception as exc:
        return CheckResult(check_id, description, FAIL, f"crashed: {type(exc).__name__}: {exc}")


@app.command()
def main(
    output_dir: Annotated[
        Path, typer.Option("--output-dir", help="Where the report files go.")
    ] = Path("."),
    only: Annotated[
        str | None, typer.Option("--only", help="Comma-separated ids such as V1,V7 (partial run).")
    ] = None,
    cpu_name: Annotated[
        str,
        typer.Option("--cpu-name", help="Exact CPU model (the OS often reports a generic name)."),
    ] = "",
    plugged_in: Annotated[
        bool,
        typer.Option("--plugged-in/--on-battery", help="Recorded in the report, not detected."),
    ] = False,
    note: Annotated[str, typer.Option("--note", help="Free text for the report.")] = "",
) -> None:
    """Run the Gate 2 acceptance checks V1-V12."""
    ids = parse_only(only, ALL_IDS)
    specs = {spec.id: spec for spec in PYTEST_CHECKS}
    results: list[CheckResult] = []
    for check_id in ids:
        typer.echo(f"running {check_id} ...")
        result = run_check(check_id, specs)
        results.append(result)
        typer.echo(f"[{result.status}] {result.id} {result.description} ({result.elapsed_s:.1f} s)")
        if result.detail:
            typer.echo(f"        {result.detail}")
    report = build_report(results, environment(cpu_name, plugged_in, note), complete=only is None)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "verify_m1_report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    (output_dir / "verify_m1_report.md").write_text(render_markdown(report), encoding="utf-8")
    typer.echo(f"\nresult: {report['result']}")
    typer.echo(f"reports written to {output_dir}")
    if is_failing(results):
        raise typer.Exit(1)


if __name__ == "__main__":
    app()
