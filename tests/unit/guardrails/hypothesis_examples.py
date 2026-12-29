"""Raise Hypothesis example counts from the environment (used by scripts/verify_m1.py)."""

from __future__ import annotations

import os

ENV_VAR = "FLUXGATE_HYPOTHESIS_EXAMPLES"


def examples(default: int) -> int:
    """`default` normally; a larger number from FLUXGATE_HYPOTHESIS_EXAMPLES when it is set."""
    raw = os.environ.get(ENV_VAR, "").strip()
    return max(default, int(raw)) if raw else default
