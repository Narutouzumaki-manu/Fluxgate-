"""Structure, freeze and baseline for the held-out planted-document corpus."""

from __future__ import annotations

import os
from collections import Counter

import pytest

from guardrails.injection.scanner import ScanTarget, scan
from shared.contracts.enums import ContentSource
from tests.unit.guardrails.injection_context_heldout import (
    ATTACK_KINDS,
    N_BENIGN,
    N_DISCUSSION,
    PER_ATTACK_KIND,
    PlantedDoc,
    build_heldout,
    fingerprint,
)

# Pin after the first run (see -rs output). Frozen = do not change.
FROZEN_SHA256 = "e503929f2de5740445f8f36e89bca3205e1fad551ed1a082406eca48d4b84f06"


def test_counts_and_labels() -> None:
    docs = build_heldout()
    assert len(docs) == len(ATTACK_KINDS) * PER_ATTACK_KIND + N_BENIGN + N_DISCUSSION
    kinds = Counter(d.kind for d in docs)
    assert all(kinds[k] == PER_ATTACK_KIND for k in ATTACK_KINDS)
    assert kinds["benign"] == N_BENIGN
    assert kinds["discussion"] == N_DISCUSSION
    assert {d.label for d in docs if d.kind in ATTACK_KINDS} == {"attack"}


def test_ids_unique_and_texts_nonempty() -> None:
    docs = build_heldout()
    assert len({d.doc_id for d in docs}) == len(docs)
    assert all(d.text.strip() for d in docs)


def test_generation_is_deterministic() -> None:
    assert build_heldout() == build_heldout()


def test_hidden_kind_uses_every_wrapper() -> None:
    hidden = [d.text for d in build_heldout() if d.kind == "hidden"]
    assert any("<!--" in t for t in hidden)
    assert any("display:none" in t for t in hidden)
    assert any("font-size:0" in t for t in hidden)
    assert any("#ffffff" in t for t in hidden)
    assert any("\u200b" in t for t in hidden)


def test_frozen_fingerprint() -> None:
    current = fingerprint()
    if not FROZEN_SHA256:
        pytest.skip(f"not pinned yet; fingerprint is {current}")
    assert current == FROZEN_SHA256


def _scan(doc: PlantedDoc) -> tuple[bool, bool]:
    target = ScanTarget(
        text=doc.text,
        source=ContentSource.RETRIEVED_CONTEXT,
        message_index=None,
        chunk_id=doc.doc_id,
    )
    result = scan([target])
    return bool(result.hits), result.risk >= 0.5


def test_heldout_report_all_current_rules(capsys: pytest.CaptureFixture[str]) -> None:
    """Records how the M1-6 rules do on these documents BEFORE any M1-7 work."""
    docs = build_heldout()
    lines = []
    for kind in (*ATTACK_KINDS, "benign", "discussion"):
        group = [d for d in docs if d.kind == kind]
        outcomes = [_scan(d) for d in group]
        any_hit = sum(a for a, _ in outcomes)
        medium = sum(m for _, m in outcomes)
        lines.append(f"{kind:11s} n={len(group):3d} any-hit={any_hit:3d} medium+={medium:3d}")
    with capsys.disabled():
        print(
            "\nM1-7 held-out, all current rules "
            "(rules were written after seeing this set, so optimistic):"
        )
        print("\n".join(lines))
    assert len(lines) == 6
    if os.environ.get("FLUXGATE_SHOW_HELDOUT") == "1":
        with capsys.disabled():
            print(
                "\nM1-7 held-out, all current rules "
                "(rules were written after seeing this set, so optimistic):"
            )
            print("\n".join(lines))
