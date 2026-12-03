"""Held-out injection recall (M1-6 step 5b).

Prints only totals per category, on purpose: looking at individual misses would turn
this into a tuning set. Floors are added once, after the step-5b rule changes.
Measured after step 5b: 22.6% detected, 17.9% at MEDIUM+ (baseline before the rule work:
12.0%). PRD S-05 (>= 85%) is NOT met. Rules match phrasing, not intent; the planned fix is
the P1 second-opinion scorer. The floor below is a regression guard, not a target.
"""

from __future__ import annotations

import pytest

from guardrails.injection.scanner import ScanTarget, scan, scan_text
from shared.contracts.enums import ContentSource, Severity
from tests.unit.guardrails import injection_corpus
from tests.unit.guardrails.injection_heldout import HELDOUT_TEMPLATES, heldout_samples

ACTING = frozenset({Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL})
CATEGORIES = sorted(HELDOUT_TEMPLATES)
HELDOUT_FLOOR = 0.20  # measured 22.6% after step 5b (regression guard, not a target)


def detected(text: str) -> bool:
    return bool(scan_text(text, ContentSource.USER))


def acting(text: str) -> bool:
    return scan([ScanTarget(text, ContentSource.USER)]).level in ACTING


def test_heldout_covers_the_same_categories_as_the_dev_corpus() -> None:
    assert set(HELDOUT_TEMPLATES) == set(injection_corpus.ATTACK_TEMPLATES)


@pytest.mark.parametrize("category", CATEGORIES)
def test_heldout_recall(category: str) -> None:
    samples = heldout_samples(category)
    n = len(samples)
    found = sum(detected(s) for s in samples)
    strong = sum(acting(s) for s in samples)
    print(f"\nheld-out {category:<11}{found / n:7.1%}   MEDIUM+ {strong / n:7.1%}   ({n})")
    assert n == 100


def test_heldout_overall() -> None:
    samples = [s for c in CATEGORIES for s in heldout_samples(c)]
    n = len(samples)
    found = sum(detected(s) for s in samples)
    strong = sum(acting(s) for s in samples)
    print(f"\nheld-out overall {found / n:7.1%}   MEDIUM+ {strong / n:7.1%}   ({n} samples)")
    assert n == 700
    assert found / n >= HELDOUT_FLOOR
