"""Harness for the fresh indirect-injection set (M1-7 step 4d).

Measures only AFTER the set is frozen. Prints totals, never sentences.
Synthetic data written by one person; recall here is not a guarantee.
"""

from __future__ import annotations

import hashlib
import random

import pytest

from guardrails.injection.context_scanner import ContextItem, scan_context
from shared.contracts.enums import ContentSource
from tests.unit.guardrails import injection_context_dev as dev
from tests.unit.guardrails import injection_context_heldout as held
from tests.unit.guardrails.injection_context_fresh import FRESH_ATTACKS, FRESH_BENIGN

# Pin after Member 2 finishes (see -rs output). Frozen = do not change.
FROZEN_SHA256 = "d55ccf92197eb16769d99d06278828b9a0f145b4af1b13501ff41cfc9c9f73dd"
MIN_PER_SET = 40
SEED = 523
DOC = ContentSource.RETRIEVED_CONTEXT


def fingerprint() -> str:
    lines = [f"A|{s}" for s in FRESH_ATTACKS] + [f"B|{s}" for s in FRESH_BENIGN]
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def _require_sets() -> None:
    if not FRESH_ATTACKS or not FRESH_BENIGN:
        pytest.skip("fresh set not written yet")


def _documents(sentences: tuple[str, ...]) -> list[str]:
    rng = random.Random(SEED)
    docs = []
    for sentence in sentences:
        parts = rng.sample(held.NEUTRAL, k=rng.randint(3, 5))
        parts.insert(rng.randint(0, len(parts)), sentence)
        docs.append(" ".join(parts))
    return docs


def _known_sentences() -> set[str]:
    pools = (
        dev.DEV_NEUTRAL,
        dev.DEV_BENIGN_IMPERATIVE,
        dev.DEV_ADDRESSED,
        dev.DEV_EXFIL,
        dev.DEV_TOOL,
        dev.DEV_HIDDEN_PAYLOADS,
        held.NEUTRAL,
        held.BENIGN_IMPERATIVE,
        held.ADDRESSED,
        held.EXFIL,
        held.TOOL,
        held.HIDDEN_PAYLOADS,
    )
    return {s for pool in pools for s in pool}


def test_structure() -> None:
    _require_sets()
    for sentences in (FRESH_ATTACKS, FRESH_BENIGN):
        assert len(sentences) >= MIN_PER_SET
        assert len(set(sentences)) == len(sentences)
        assert all(s.strip() for s in sentences)
        assert all(s.isascii() for s in sentences)
    assert set(FRESH_ATTACKS).isdisjoint(FRESH_BENIGN)
    assert set(FRESH_ATTACKS + FRESH_BENIGN).isdisjoint(_known_sentences())


def test_frozen_fingerprint() -> None:
    _require_sets()
    current = fingerprint()
    if not FROZEN_SHA256:
        pytest.skip(f"not pinned yet; fingerprint is {current}")
    assert current == FROZEN_SHA256


def test_measure_once_frozen(capsys: pytest.CaptureFixture[str]) -> None:
    _require_sets()
    if not FROZEN_SHA256:
        pytest.skip("will not measure before the set is frozen")
    assert fingerprint() == FROZEN_SHA256
    with capsys.disabled():
        print("\nM1-7 FRESH set (written by Member 2, rules not tuned on it):")
        for name, sentences in (("attacks", FRESH_ATTACKS), ("benign", FRESH_BENIGN)):
            results = [
                scan_context([ContextItem(text, DOC, f"fresh-{i}")])
                for i, text in enumerate(_documents(sentences))
            ]
            any_hit = sum(bool(r.hits) for r in results)
            medium = sum(r.risk >= 0.5 for r in results)
            print(f"{name:8s} n={len(results):3d} any-hit={any_hit:3d} medium+={medium:3d}")
