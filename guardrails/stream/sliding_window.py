"""
Sliding-window stream redactor (M1-5).

Pieces of a model answer go in; text that is safe to show comes out. The aim is that, for
ANY way the answer is chopped up, the output equals the one-shot redact_response_text of
the whole answer.

The cut (how much to emit) obeys three rules:
  A. hold at least `window` characters back, so multi-word values can finish;
  B. never cut through a detection or a placeholder;
  C. never cut inside a word or a number, so glued values are scanned together.

A cap (`max_hold`) bounds how much is held. If a block grows past it, everything held is
replaced by one placeholder and the rest of that word is hidden too: the fail-safe can only
hide MORE than the one-shot answer, never less.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace

from guardrails.detection import Detection
from guardrails.findings import finding_from_detection
from guardrails.pii.redactor import LOOKALIKE_RULE_ID, redact_spans, scan_text
from guardrails.pii.vault import PLACEHOLDER_RE, Vault
from shared.contracts.enums import FindingType
from shared.contracts.guardrails import Finding

WINDOW = 96  # characters always held back (TRD A6.2 default)
MIN_WINDOW = 64  # smaller cannot hold a spaced card, a phone number or `name = "value"`
CONTEXT = 64  # already-emitted text kept so detectors can look backward
MAX_HOLD = 4096  # most characters ever held; also bounds the cost of rescanning them
OVERFLOW_RULE_ID = "FG-STREAM-OVERFLOW-001"

# Both are found in the cleaned text, where hidden characters are already gone.
# A word is a run of visible ASCII: Chinese, Japanese or Thai text is not held back.
_WORD = re.compile(r"[!-~]+")
_NUMBER = re.compile(r"\+?[0-9](?:[ +-]?[0-9])*")
_NOT_WORD = re.compile(r"[^!-~]")  # the first character that ends a word


def _redact_everything(_: Detection) -> bool:
    return True


@dataclass
class StreamFlushResult:
    text: str = ""
    findings: list[Finding] = field(default_factory=list)


class SlidingWindowRedactor:
    """One instance per streamed answer (per choice). Not thread-safe, by design."""

    def __init__(
        self,
        vault: Vault,
        *,
        should_redact: Callable[[Detection], bool] = _redact_everything,
        window: int = WINDOW,
        max_hold: int = MAX_HOLD,
    ) -> None:
        if window < MIN_WINDOW:
            raise ValueError(f"window must be at least {MIN_WINDOW} characters")
        if max_hold <= window:
            raise ValueError("max_hold must be larger than the window")
        self._vault = vault
        self._should_redact = should_redact
        self._window = window
        self._max_hold = max_hold
        self._context = ""  # raw tail of what was already emitted
        self._pending = ""  # received but not yet emitted
        self._offset = 0  # raw characters consumed so far
        self._findings: list[Finding] = []  # what was hidden; offsets in the raw stream
        self._swallowing = False  # hiding the rest of a word that overflowed the cap
        self._finished = False

    @property
    def held(self) -> int:
        """How many characters are being held back right now."""
        return len(self._pending)

    @property
    def findings(self) -> list[Finding]:
        """Everything hidden so far, with offsets in the raw stream. Masked previews only."""
        return list(self._findings)

    def feed(self, delta_text: str) -> str:
        """Add a piece of the answer. Returns the text that is safe to show now (maybe "")."""
        if self._finished:
            raise RuntimeError("the stream has already finished")
        if not delta_text:
            return ""
        if self._swallowing:
            delta_text = self._swallow(delta_text)
            if not delta_text:
                return ""
        self._pending += delta_text
        return self._release(final=False)

    def flush(self) -> StreamFlushResult:
        """The answer is over: release everything that is held. Call once."""
        if self._finished:
            return StreamFlushResult()
        text = self._release(final=True)
        self._finished = True
        self._context = ""
        self._pending = ""
        return StreamFlushResult(text=text, findings=list(self._findings))

    # ---------------------------------------------------------------------------------
    def _release(self, *, final: bool) -> str:
        pending = self._pending
        if not pending:
            return ""
        base = len(self._context)
        window = self._context + pending
        view, found = scan_text(window)
        located: list[Detection] = []  # what the one-shot reference would hide, in window offsets
        for d in found:
            if d.rule_id == LOOKALIKE_RULE_ID or not self._should_redact(d):
                continue
            start, end = view.original_span(d.start, d.end)
            located.append(replace(d, start=start, end=end))
        tokens = [
            view.original_span(*m.span())
            for pattern in (_WORD, _NUMBER)
            for m in pattern.finditer(view.text)
        ]
        cut = len(pending) if final else self._safe_cut(window, base, located, tokens)
        text = self._emit(pending, cut, base, located) if cut else ""
        if len(self._pending) > self._max_hold:
            text += self._overflow()
        return text

    def _emit(self, pending: str, cut: int, base: int, located: list[Detection]) -> str:
        # After an overflow, a detection can start in already-consumed context and end in the
        # pending text. Its tail must still be hidden: clamp the start to this text.
        inside = [
            replace(d, start=max(d.start, base) - base, end=d.end - base)
            for d in located
            if d.end > base and d.end <= base + cut
        ]
        hidden = redact_spans(pending[:cut], inside, self._vault)
        for d in hidden.redacted:
            absolute = replace(d, start=d.start + self._offset, end=d.end + self._offset)
            self._findings.append(finding_from_detection(absolute, pending[d.start : d.end]))
        self._offset += cut
        self._context = (self._context + pending[:cut])[-CONTEXT:]
        self._pending = pending[cut:]
        return self._vault.restore(hidden.text)

    def _overflow(self) -> str:
        """Fail-safe: the held text passed the cap, so hide all of it and the rest of its word."""
        held = self._pending
        overflow = Detection(
            FindingType.SECRET_TOKEN,
            OVERFLOW_RULE_ID,
            self._offset,
            self._offset + len(held),
            1.0,
            never_restore=True,
        )
        self._findings.append(finding_from_detection(overflow, None, meta={"overflow": "1"}))
        placeholder = self._vault.placeholder_for("SECRET", held, restorable=False)
        self._offset += len(held)
        self._context = (self._context + held)[-CONTEXT:]
        self._pending = ""
        self._swallowing = True
        return placeholder

    def _swallow(self, text: str) -> str:
        """Hide the part of `text` that still belongs to the overflowed word; return the rest."""
        stop = _NOT_WORD.search(text)
        end = stop.start() if stop is not None else len(text)
        if end:
            self._offset += end
            self._context = (self._context + text[:end])[-CONTEXT:]
            latest = self._findings[-1]
            first, last_end = latest.span or (0, 0)
            self._findings[-1] = latest.model_copy(update={"span": (first, last_end + end)})
        if stop is None:
            return ""  # the whole piece was still inside the word
        self._swallowing = False
        return text[end:]

    def _safe_cut(
        self, window: str, base: int, located: list[Detection], tokens: list[tuple[int, int]]
    ) -> int:
        cut = max(0, len(window) - base - self._window)  # rule A
        blocks = [(d.start, d.end) for d in located]  # rule B
        blocks += [(m.start(), m.end()) for m in PLACEHOLDER_RE.finditer(window)]
        blocks += tokens  # rule C
        moved = True
        while moved and cut > 0:
            moved = False
            for start, end in blocks:
                if start < base + cut < end:
                    cut = max(0, start - base)
                    moved = True
                    break
        return cut
