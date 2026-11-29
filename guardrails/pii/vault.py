"""Request-scoped redaction vault and placeholder format (M1-4, decision D-007).

The vault lives in RAM for one request and is never persisted or logged. Only values the
policy allows to be restored keep their raw text; everything else is remembered only as a
salted hash, so a secret is not kept in memory longer than needed.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections.abc import Callable

PLACEHOLDER_PREFIX = "[[FG:"
NONCE_LEN = 4  # hex characters, new for every request
KINDS = frozenset({"EMAIL", "PHONE", "AADHAAR", "PAN", "CARD", "SECRET", "KEY", "CUSTOM"})
PLACEHOLDER_RE = re.compile(
    r"\[\[FG:(?P<kind>[A-Z]{3,8}):(?P<n>[0-9]{1,6}):(?P<nonce>[0-9a-f]{4})\]\]"
)
_NONCE_RE = re.compile(r"[0-9a-f]{4}")


def format_placeholder(kind: str, n: int, nonce: str) -> str:
    return f"{PLACEHOLDER_PREFIX}{kind}:{n}:{nonce}]]"


class Vault:
    """Placeholder <-> value map for ONE request. Satisfies the RedactionVault protocol."""

    def __init__(self, nonce: str | None = None) -> None:
        self.nonce = nonce if nonce is not None else os.urandom(NONCE_LEN // 2).hex()
        if _NONCE_RE.fullmatch(self.nonce) is None:
            raise ValueError("nonce must be 4 lower-case hex characters")
        self._counts: dict[str, int] = {}
        self._known: dict[tuple[str, str], str] = {}  # (kind, value or hash) -> placeholder
        self._restorable: dict[str, str] = {}  # placeholder -> original value

    def _digest(self, value: str) -> str:
        return hashlib.sha256(f"{self.nonce}|{value}".encode()).hexdigest()

    def placeholder_for(self, kind: str, value: str, *, restorable: bool) -> str:
        """The placeholder for `value`. The same value always gets the same placeholder."""
        if kind not in KINDS:
            raise ValueError(f"unknown placeholder kind: {kind!r}")
        key = (kind, "v:" + value) if restorable else (kind, "h:" + self._digest(value))
        existing = self._known.get(key)
        if existing is not None:
            return existing
        n = self._counts.get(kind, 0) + 1
        self._counts[kind] = n
        placeholder = format_placeholder(kind, n, self.nonce)
        self._known[key] = placeholder
        if restorable:
            self._restorable[placeholder] = value
        return placeholder

    def restore(self, text: str, *, escape: Callable[[str], str] | None = None) -> str:
        """Swap known, restorable placeholders back for their values. One pass, no re-scan.

        `escape` (optional) transforms each restored value first, e.g. to JSON-escape it
        when the text is the inside of a JSON string.
        """
        if not self._restorable:
            return text

        def swap(m: re.Match[str]) -> str:
            value = self._restorable.get(m.group(0))
            if value is None:
                return m.group(0)  # unknown, foreign or non-restorable: left exactly as it is
            return value if escape is None else escape(value)

        return PLACEHOLDER_RE.sub(swap, text)

    def clear(self) -> None:
        self._counts.clear()
        self._known.clear()
        self._restorable.clear()

    def __len__(self) -> int:
        return len(self._known)

    def __repr__(self) -> str:  # never show contents
        return f"<Vault placeholders={len(self)}>"
