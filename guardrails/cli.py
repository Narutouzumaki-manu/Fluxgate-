"""Command line for the guardrail engine (M1-12): check, redact, stream-sim, scan-context.

Every command runs the real engine from build_guardrail_engine. Findings show masked previews
only. redact and stream-sim print the sanitized text. Use synthetic text only.
Exit codes: 0 ok, 1 stream-sim check failed, 2 usage or engine error, 3 BLOCK.
"""

import asyncio
import itertools
import json
from collections.abc import Coroutine, Iterator
from pathlib import Path
from typing import Annotated, Any, NoReturn, TypeVar

import typer

from guardrails import build_guardrail_engine
from shared.config import Settings
from shared.contracts.context import RequestContext, TenantContext
from shared.contracts.enums import Decision
from shared.contracts.guardrails import Finding, GuardrailResult
from shared.contracts.openai_models import (
    ChatCompletionChoice,
    ChatCompletionRequest,
    ChatCompletionResponse,
    ChatMessage,
    FluxGateOptions,
    RetrievedChunk,
)

EXIT_CHECK_FAILED = 1
EXIT_ERROR = 2
EXIT_BLOCK = 3
T = TypeVar("T")

app = typer.Typer(
    name="guardrails",
    help="Run the FluxGate guardrail engine from the command line (synthetic text only).",
    add_completion=False,
    no_args_is_help=True,
)

PolicyOption = Annotated[str, typer.Option("--policy", help="Guardrail policy name.")]
DirOption = Annotated[
    Path | None, typer.Option("--policies-dir", help="Folder with the policy YAML files.")
]
JsonOption = Annotated[bool, typer.Option("--json", help="Print the result as JSON.")]
TextArgument = Annotated[
    str, typer.Argument(help='Text, or "@file.txt" to read a file (quote it in PowerShell).')
]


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


def _settings(policies_dir: Path | None) -> Settings:
    return Settings() if policies_dir is None else Settings(policies_dir=policies_dir)


def _context(policy: str) -> RequestContext:
    tenant = TenantContext(
        tenant_id="cli", key_id="cli", key_prefix="fgx-cli", guardrail_policy=policy
    )
    return RequestContext(request_id="req_CLI", tenant=tenant, received_at_unix_ms=0)


def _request(text: str) -> ChatCompletionRequest:
    return ChatCompletionRequest(model="cli", messages=[ChatMessage(role="user", content=text)])


async def _inspect(
    request: ChatCompletionRequest, policy: str, policies_dir: Path | None
) -> GuardrailResult:
    engine = build_guardrail_engine(_settings(policies_dir))
    return await engine.inspect_inbound(_context(policy), request)


def _types(result: GuardrailResult) -> str:
    return ", ".join(f"{k}={v}" for k, v in sorted(result.redacted_types.items())) or "none"


def _finding_line(f: Finding) -> str:
    index = f.message_index if f.message_index is not None else "-"
    where = f"chunk {f.chunk_id}" if f.chunk_id else f"{f.source.value}#{index}"
    return (
        f"{f.rule_id:<24} {f.type.value:<20} {f.severity.value:<8} "
        f"conf {f.confidence:.2f}  {where}  {f.masked_preview or '-'}  -> {f.action.value}"
    )


def _print_summary(result: GuardrailResult) -> None:
    typer.echo(f"decision: {result.decision.value}")
    typer.echo(f"risk: {result.risk_score:.2f} ({result.risk_level.value})")
    typer.echo(f"policy: {result.policy_name} (version {result.policy_version})")


def _print_result(result: GuardrailResult) -> None:
    _print_summary(result)
    typer.echo(f"cache clean: {'yes' if result.cache_clean else 'no'}")
    typer.echo(f"redactions: {result.redaction_count} ({_types(result)})")
    typer.echo(f"reason: {result.reason or '-'}")
    typer.echo(f"findings: {len(result.findings)}")
    for finding in result.findings:
        typer.echo("  " + _finding_line(finding))


def _restore(vault: Any, text: str) -> str:
    return text if vault is None else str(vault.restore(text))


@app.command()
def check(
    text: TextArgument,
    policy: PolicyOption = "default",
    policies_dir: DirOption = None,
    as_json: JsonOption = False,
) -> None:
    """Score a text for injection risk and sensitive data. Exit code 3 means BLOCK."""
    result = _run(_inspect(_request(_read_text(text)), policy, policies_dir))
    if as_json:
        typer.echo(result.model_dump_json(exclude={"sanitized_request"}, indent=2))
    else:
        _print_result(result)
    if result.decision == Decision.BLOCK:
        raise typer.Exit(EXIT_BLOCK)


@app.command()
def redact(
    text: TextArgument,
    policy: PolicyOption = "default",
    policies_dir: DirOption = None,
    restore: Annotated[
        bool, typer.Option("--restore", help="Also print the text with values restored.")
    ] = False,
) -> None:
    """Print the text as the provider would receive it (sensitive values replaced)."""
    result = _run(_inspect(_request(_read_text(text)), policy, policies_dir))
    request = result.sanitized_request
    if request is None:
        typer.echo("blocked: nothing to redact (the policy blocked this request)")
        raise typer.Exit(EXIT_BLOCK)
    sanitized = str(request.messages[0].content)
    typer.echo("sanitized:")
    typer.echo(sanitized)
    typer.echo(f"redactions: {result.redaction_count} ({_types(result)})")
    if restore:
        restored = _restore(result.vault, sanitized)
        typer.echo("restored (non-secret values only; synthetic data!):")
        typer.echo(restored)
        if restored == sanitized and result.redaction_count:
            typer.echo(
                "note: nothing was restored "
                "(the policy does not restore these types, or they are secrets)"
            )


# ---- stream-sim ----------------------------------------------------------------------
def _random_sizes(seed: int) -> Iterator[int]:
    """Deterministic piece sizes 1..8 (a small LCG, so a seed always gives the same cuts)."""
    state = (seed & 0x7FFFFFFF) or 1
    while True:
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        yield 1 + (state >> 16) % 8


def _split(text: str, size: str, seed: int) -> list[str]:
    if size == "random":
        sizes: Iterator[int] = _random_sizes(seed)
    else:
        try:
            fixed = int(size)
        except ValueError:
            raise typer.BadParameter("--chunk-size must be a number or 'random'") from None
        if fixed < 1:
            raise typer.BadParameter("--chunk-size must be at least 1")
        sizes = itertools.repeat(fixed)
    pieces: list[str] = []
    position = 0
    while position < len(text):
        step = next(sizes)
        pieces.append(text[position : position + step])
        position += step
    return pieces


async def _simulate(
    text: str, pieces: list[str], policy: str, policies_dir: Path | None
) -> tuple[list[tuple[str, str]], str]:
    engine = build_guardrail_engine(_settings(policies_dir))
    ctx = _context(policy)
    inbound = await engine.inspect_inbound(ctx, _request("stream simulation"))
    redactor = engine.new_stream_redactor(ctx, inbound)
    rows = [(piece, redactor.feed(piece)) for piece in pieces]
    rows.append(("<flush>", redactor.flush().text))
    response = ChatCompletionResponse(
        id="chatcmpl-cli",
        created=1,
        model="cli",
        choices=[
            ChatCompletionChoice(
                index=0,
                message=ChatMessage(role="assistant", content=text),
                finish_reason="stop",
            )
        ],
    )
    scanned = await engine.scan_response(ctx, response, inbound)
    return rows, scanned.sanitized_text or ""


@app.command()
def stream_sim(
    text: TextArgument,
    chunk_size: Annotated[
        str, typer.Option("--chunk-size", help="Characters per chunk (1, 3, ...) or 'random'.")
    ] = "3",
    seed: Annotated[int, typer.Option("--seed", help="Seed for 'random' chunk sizes.")] = 7,
    canary: Annotated[
        list[str] | None,
        typer.Option("--canary", help="A string that must never appear in the output."),
    ] = None,
    policy: PolicyOption = "default",
    policies_dir: DirOption = None,
) -> None:
    """Feed a text through the stream redactor in chunks (the text is treated as model output)."""
    body = _read_text(text)
    pieces = _split(body, chunk_size, seed)
    rows, expected = _run(_simulate(body, pieces, policy, policies_dir))
    emitted = "".join(out for _, out in rows)
    typer.echo(f"chunks: {len(pieces)} (chunk size: {chunk_size}, seed: {seed})")
    for number, (piece, out) in enumerate(rows, start=1):
        typer.echo(f"{number:>3}  received {piece!a}  emitted {out!a}")
    typer.echo(f"emitted:  {emitted!a}")
    typer.echo(f"expected: {expected!a}")
    canaries = canary or []
    leaked = [c for c in canaries if c in emitted]
    if not canaries:
        status = "skipped (give --canary)"
    elif leaked:
        status = "FAIL"
    else:
        status = "PASS"
    matches = emitted == expected
    typer.echo(f"leak check: {status}")
    typer.echo(f"matches one-shot redaction: {'yes' if matches else 'NO'}")
    if leaked or not matches:
        raise typer.Exit(EXIT_CHECK_FAILED)


# ---- scan-context --------------------------------------------------------------------
_CHUNK_HELP = 'each line must be {"chunk_id": "...", "text": "...", "source": "..."}'


def _read_chunks(raw: str) -> list[RetrievedChunk]:
    chunks: list[RetrievedChunk] = []
    for number, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            chunks.append(RetrievedChunk(**json.loads(line)))
        except (TypeError, ValueError):
            raise typer.BadParameter(f"line {number}: {_CHUNK_HELP}") from None
    if not chunks:
        raise typer.BadParameter("no chunks found")
    return chunks


def _print_chunks(result: GuardrailResult, chunks: list[RetrievedChunk]) -> None:
    _print_summary(result)
    by_chunk: dict[str, list[Finding]] = {c.chunk_id: [] for c in chunks}
    for finding in result.findings:
        by_chunk.get(finding.chunk_id or "", []).append(finding)
    for chunk_id, found in by_chunk.items():
        if not found:
            typer.echo(f"{chunk_id}  clean")
            continue
        rules = ",".join(sorted({f.rule_id for f in found}))
        top = max(f.confidence for f in found)
        typer.echo(f"{chunk_id}  findings={len(found)}  max_conf={top:.2f}  rules={rules}")


@app.command()
def scan_context(
    chunks: Annotated[
        str, typer.Argument(help='JSON lines file with the chunks, as "@chunks.jsonl".')
    ],
    policy: PolicyOption = "default",
    policies_dir: DirOption = None,
    as_json: JsonOption = False,
) -> None:
    """Scan retrieved document chunks for indirect injection. Exit code 3 means BLOCK."""
    parsed = _read_chunks(_read_text(chunks))
    request = ChatCompletionRequest(
        model="cli",
        messages=[ChatMessage(role="user", content="Summarize the documents.")],
        fluxgate=FluxGateOptions(retrieved_context=parsed),
    )
    result = _run(_inspect(request, policy, policies_dir))
    if as_json:
        typer.echo(result.model_dump_json(exclude={"sanitized_request"}, indent=2))
    else:
        _print_chunks(result, parsed)
    if result.decision == Decision.BLOCK:
        raise typer.Exit(EXIT_BLOCK)


if __name__ == "__main__":  # pragma: no cover
    app()
