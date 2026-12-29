"""Command line for the cache (M1-12): store, lookup, stats, sweep, threshold-sweep.

Works on a SQLite file (default data/cli_cache.db, git-ignored), so a store in one command can
be looked up in the next. cache/ may not import guardrails/, so `store` writes a response as if
the guardrails had allowed it (clean synthetic inbound result, policy version "cli-v1"). The
eligibility and poisoning checks still run. Use synthetic text only.
"""

import asyncio
import json
import os
from collections.abc import AsyncIterator, Coroutine
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, NoReturn, TypeVar

import aiosqlite
import typer

from cache.embedding import EmbeddingService
from cache.engine import TieredCacheEngine
from cache.entity_guard import entity_guard_mismatch
from cache.keys import make_exact_key
from shared.config import Settings
from shared.contracts.cache import CacheKeys, CacheResult, CacheStoreRequest
from shared.contracts.context import RequestContext, TenantContext
from shared.contracts.enums import Decision, ProviderName, Severity
from shared.contracts.guardrails import GuardrailResult, ResponseScanResult
from shared.contracts.openai_models import (
    ChatCompletionChoice,
    ChatCompletionRequest,
    ChatCompletionResponse,
    ChatCompletionUsage,
    ChatMessage,
)
from shared.db.connection import open_db

POLICY_VERSION = "cli-v1"
DEFAULT_DB = Path("data/cli_cache.db")
MIGRATIONS = Path(__file__).resolve().parents[1] / "shared" / "db" / "migrations"
EXIT_ERROR = 2
T = TypeVar("T")

app = typer.Typer(
    name="cache",
    help="Try the FluxGate cache from the command line (synthetic text only).",
    add_completion=False,
    no_args_is_help=True,
)

DbOption = Annotated[Path, typer.Option("--db", help="SQLite file used by the CLI.")]
TenantOption = Annotated[str, typer.Option("--tenant", help="Tenant id.")]
ModelOption = Annotated[str, typer.Option("--model", help="Model name in the request.")]
TemperatureOption = Annotated[
    float, typer.Option("--temperature", min=0, max=2, help="Request temperature.")
]
PromptOption = Annotated[str, typer.Option("--prompt", help="The question.")]


def _offline() -> None:  # pragma: no cover
    os.environ.setdefault("HF_HUB_OFFLINE", "1")


def make_engine(
    conn: aiosqlite.Connection, settings: Settings
) -> TieredCacheEngine:  # pragma: no cover
    """The real engine with the local MiniLM. Tests replace this with a fake embedder."""
    _offline()
    return TieredCacheEngine(settings, conn)


def make_embedder(settings: Settings) -> EmbeddingService:  # pragma: no cover
    _offline()
    return EmbeddingService(settings.embed_model_path, threads=settings.cpu_threads)


def _fail(message: str) -> NoReturn:
    typer.echo(f"error: {message}", err=True)
    raise typer.Exit(EXIT_ERROR)


def _run(coro: Coroutine[Any, Any, T]) -> T:
    try:
        return asyncio.run(coro)
    except Exception as exc:
        _fail(f"{type(exc).__name__}: {exc}")


def _read_text(value: str) -> str:
    if not value.startswith("@"):
        return value
    path = Path(value[1:])
    try:
        return path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        raise typer.BadParameter(f"cannot read {path}") from None


async def open_cli_db(path: Path, tenants: tuple[str, ...]) -> aiosqlite.Connection:
    """Open the CLI database; create the cache tables on first use and make sure tenants exist."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = await open_db(path)
    cursor = await conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'cache_entries'"
    )
    exists = await cursor.fetchone()
    await cursor.close()
    if exists is None:
        for sql_file in sorted(MIGRATIONS.glob("000[0-2]_*.sql")):
            await conn.executescript(sql_file.read_text(encoding="utf-8"))
    for tenant in tenants:
        await conn.execute(
            "INSERT OR IGNORE INTO tenants (id, name, created_at, updated_at) VALUES (?, ?, 0, 0)",
            (tenant, tenant),
        )
    await conn.commit()
    return conn


@asynccontextmanager
async def _open(
    db: Path, tenant: str
) -> AsyncIterator[tuple[TieredCacheEngine, aiosqlite.Connection]]:
    conn = await open_cli_db(db, (tenant,))
    try:
        engine = make_engine(conn, Settings())
        try:
            yield engine, conn
        finally:
            engine.close()
    finally:
        await conn.close()


def build_request(
    prompt: str, model: str, temperature: float, max_tokens: int | None
) -> ChatCompletionRequest:
    return ChatCompletionRequest(
        model=model,
        messages=[ChatMessage(role="user", content=prompt)],
        temperature=temperature,
        max_tokens=max_tokens,
    )


def _ctx(tenant: str) -> RequestContext:
    return RequestContext(
        request_id="req_CLI",
        tenant=TenantContext(tenant_id=tenant, key_id="cli", key_prefix="fgx-cli"),
        received_at_unix_ms=0,
    )


def _clean_inbound() -> GuardrailResult:
    return GuardrailResult(
        request_id="req_CLI",
        decision=Decision.ALLOW,
        risk_score=0.0,
        risk_level=Severity.INFO,
        policy_name="cli",
        policy_version=POLICY_VERSION,
    )


def _num(value: float | None, spec: str = ".4f") -> str:
    return "-" if value is None else format(value, spec)


def _line(label: str, r: CacheResult) -> str:
    bypass = r.bypass_reason.value if r.bypass_reason else "-"
    return (
        f"{label}: {r.outcome.value} similarity={_num(r.similarity)} "
        f"near_miss={_num(r.near_miss_similarity)} mismatch={r.compat_mismatch or '-'} "
        f"bypass={bypass} embed_ms={r.embed_ms:.1f} search_ms={r.search_ms:.1f} "
        f"total_ms={r.latency_ms:.2f}"
    )


def _answer(r: CacheResult) -> str:
    if r.response is None:
        raise RuntimeError("Cache result does not contain a response")
    return str(r.response.choices[0].message.content)


# ---- store ---------------------------------------------------------------------------
async def _store(
    db: Path, tenant: str, prompt: str, answer: str, model: str, temperature: float, ttl: int | None
) -> None:
    request = build_request(prompt, model, temperature, None)
    prompt_tokens, completion_tokens = len(prompt.split()), len(answer.split())
    response = ChatCompletionResponse(
        id="chatcmpl-cli",
        created=1,
        model=model,
        choices=[
            ChatCompletionChoice(
                index=0,
                message=ChatMessage(role="assistant", content=answer),
                finish_reason="stop",
            )
        ],
        usage=ChatCompletionUsage(
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            total_tokens=prompt_tokens + completion_tokens,
        ),
    )
    store_request = CacheStoreRequest(
        tenant_id=tenant,
        keys=CacheKeys(exact_key=make_exact_key(request, tenant, POLICY_VERSION)),
        sanitized_request=request,
        response=response,
        guardrail_inbound=_clean_inbound(),
        response_scan=ResponseScanResult(decision=Decision.ALLOW),
        provider=ProviderName.GROQ,
        model_served=model,
        ttl_seconds=ttl,
    )
    async with _open(db, tenant) as (engine, _):
        decision = await engine.maybe_store(store_request)
    typer.echo(f"stored: {'yes' if decision.stored else 'no'}")
    typer.echo(f"entry: {decision.entry_id or '-'}")
    typer.echo(f"reasons: {', '.join(r.value for r in decision.ineligible_reasons) or '-'}")


@app.command()
def store(
    prompt: PromptOption,
    response: Annotated[str, typer.Option("--response", help="The answer to cache.")],
    tenant: TenantOption = "t1",
    db: DbOption = DEFAULT_DB,
    model: ModelOption = "cli-model",
    temperature: TemperatureOption = 0.2,
    ttl: Annotated[int | None, typer.Option("--ttl", min=1, help="Seconds to live.")] = None,
) -> None:
    """Store an answer (eligibility and poisoning checks apply; no guardrail scan)."""
    _run(_store(db, tenant, prompt, response, model, temperature, ttl))


# ---- lookup --------------------------------------------------------------------------
async def _lookup(
    db: Path, tenant: str, prompt: str, model: str, temperature: float, max_tokens: int | None
) -> None:
    request = build_request(prompt, model, temperature, max_tokens)
    ctx = _ctx(tenant)
    async with _open(db, tenant) as (engine, _):
        exact = await engine.lookup_exact(ctx, request, POLICY_VERSION)
        typer.echo(_line("L1", exact))
        if exact.hit:
            typer.echo(f"answer: {_answer(exact)}")
        else:
            keys = exact.keys or CacheKeys(
                exact_key=make_exact_key(request, tenant, POLICY_VERSION)
            )
            semantic = await engine.lookup_semantic(ctx, request, _clean_inbound(), keys)
            typer.echo(_line("L2", semantic))
            if semantic.hit:
                typer.echo(f"answer: {_answer(semantic)}")
        await engine.flush_hit_counters()


@app.command()
def lookup(
    prompt: PromptOption,
    tenant: TenantOption = "t1",
    db: DbOption = DEFAULT_DB,
    model: ModelOption = "cli-model",
    temperature: TemperatureOption = 0.2,
    max_tokens: Annotated[
        int | None, typer.Option("--max-tokens", min=1, help="Request token limit.")
    ] = None,
) -> None:
    """Look a question up: L1 (exact) first, then L2 (semantic)."""
    _run(_lookup(db, tenant, prompt, model, temperature, max_tokens))


# ---- stats ---------------------------------------------------------------------------
async def _stats(db: Path, tenant: str) -> None:
    async with _open(db, tenant) as (engine, conn):
        entries = (await engine.stats(tenant))["entries"]
        cursor = await conn.execute(
            "SELECT COALESCE(SUM(hit_count_l1), 0), COALESCE(SUM(hit_count_l2), 0), "
            "COALESCE(SUM(response_bytes), 0), "
            "(SELECT COUNT(*) FROM cache_vectors WHERE tenant_id = ?) "
            "FROM cache_entries WHERE tenant_id = ?",
            (tenant, tenant),
        )
        row = next(iter(await cursor.fetchall()))
        await cursor.close()
    typer.echo(f"tenant: {tenant}")
    typer.echo(f"entries: {entries}")
    typer.echo(f"vectors: {row[3]}")
    typer.echo(f"l1_hits: {row[0]}")
    typer.echo(f"l2_hits: {row[1]}")
    typer.echo(f"response_bytes: {row[2]}")


@app.command()
def stats(tenant: TenantOption = "t1", db: DbOption = DEFAULT_DB) -> None:
    """Entries, vectors and hit totals stored for a tenant (read from the database)."""
    _run(_stats(db, tenant))


# ---- sweep ---------------------------------------------------------------------------
async def _sweep(db: Path, limit: int) -> None:
    async with _open(db, "default") as (engine, _):
        removed = await engine.sweep_once(limit)
    typer.echo(f"removed: {removed}")


@app.command()
def sweep(
    db: DbOption = DEFAULT_DB,
    limit: Annotated[int, typer.Option("--limit", min=1, help="Entries per sweep.")] = 500,
) -> None:
    """Remove expired entries (rows, vectors and index ids)."""
    _run(_sweep(db, limit))


# ---- threshold-sweep -----------------------------------------------------------------
_PAIR_HELP = 'each line must be {"a": "...", "b": "...", "same": true|false}'


def _read_pairs(raw: str) -> list[tuple[str, str, bool]]:
    pairs: list[tuple[str, str, bool]] = []
    for number, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            data = json.loads(line)
            a, b, same = data["a"], data["b"], data["same"]
        except (ValueError, KeyError, TypeError):
            raise typer.BadParameter(f"line {number}: {_PAIR_HELP}") from None
        if not (isinstance(a, str) and isinstance(b, str) and isinstance(same, bool)):
            raise typer.BadParameter(f"line {number}: {_PAIR_HELP}")
        pairs.append((a, b, same))
    if not pairs:
        raise typer.BadParameter("no pairs found")
    return pairs


def _thresholds(start: float, end: float, step: float) -> list[float]:
    if step <= 0 or start > end:
        raise typer.BadParameter("need --step > 0 and --from <= --to")
    count = round((end - start) / step) + 1
    return [round(start + i * step, 6) for i in range(count) if start + i * step <= end + 1e-9]


def _rate(hits: int, total: int) -> str:
    return "n/a" if total == 0 else f"{hits}/{total} ({hits / total:.3f})"


async def _threshold_sweep(
    pairs: list[tuple[str, str, bool]], thresholds: list[float], guard: bool
) -> None:
    embedder = make_embedder(Settings())
    try:
        sims: list[float] = []
        for a, b, _ in pairs:
            va = await embedder.embed(a)
            vb = await embedder.embed(b)
            sims.append(float(va @ vb))
        model = embedder.model_name
    finally:
        embedder.close()
    passes = [(not guard) or entity_guard_mismatch(a, b) is None for a, b, _ in pairs]
    n_same = sum(1 for _, _, same in pairs if same)
    typer.echo(
        f"pairs: {len(pairs)} (same={n_same}, different={len(pairs) - n_same})  "
        f"guard: {'on' if guard else 'off'}  embedder: {model}"
    )
    for t in thresholds:
        same_hits = sum(
            1
            for (_, _, same), s, ok in zip(pairs, sims, passes, strict=True)
            if same and ok and s > t
        )
        diff_hits = sum(
            1
            for (_, _, same), s, ok in zip(pairs, sims, passes, strict=True)
            if not same and ok and s > t
        )
        typer.echo(
            f"{t:.2f}  same={_rate(same_hits, n_same)}  "
            f"different={_rate(diff_hits, len(pairs) - n_same)}"
        )
    typer.echo("rates are on the pairs you gave, not a general false-hit rate")


@app.command()
def threshold_sweep(
    pairs: Annotated[
        str,
        typer.Option("--pairs", help='JSON lines file with the pairs, as "@pairs.jsonl".'),
    ],
    start: Annotated[float, typer.Option("--from", min=0, max=1)] = 0.80,
    end: Annotated[float, typer.Option("--to", min=0, max=1)] = 0.98,
    step: Annotated[float, typer.Option("--step")] = 0.01,
    guard: Annotated[
        bool,
        typer.Option("--guard/--no-guard", help="Apply the entity guard."),
    ] = True,
) -> None:
    """Hit rate on same-meaning pairs and false-hit rate on different-meaning pairs."""
    parsed = _read_pairs(_read_text(pairs))
    _run(_threshold_sweep(parsed, _thresholds(start, end, step), guard))


if __name__ == "__main__":  # pragma: no cover
    app()
