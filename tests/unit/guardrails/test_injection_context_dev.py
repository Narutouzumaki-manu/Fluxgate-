"""Structure and baseline for the dev planted-document corpus (M1-7 step 3b)."""

from __future__ import annotations

from collections import Counter

import pytest

from guardrails.injection import context_scan
from guardrails.injection.context_scan import discussion_factor
from guardrails.injection.scanner import ScanTarget, scan
from shared.contracts.enums import ContentSource
from tests.unit.guardrails import injection_context_dev as dev
from tests.unit.guardrails import injection_context_heldout as held
from tests.unit.guardrails.injection_context_heldout import PlantedDoc

POOLS_DEV = (
    dev.DEV_NEUTRAL,
    dev.DEV_BENIGN_IMPERATIVE,
    dev.DEV_ADDRESSED,
    dev.DEV_EXFIL,
    dev.DEV_TOOL,
    dev.DEV_HIDDEN_PAYLOADS,
    dev.DEV_DISCUSSION_TEMPLATES,
    dev.DEV_DISCUSSED_ATTACKS,
)
POOLS_HELD = (
    held.NEUTRAL,
    held.BENIGN_IMPERATIVE,
    held.ADDRESSED,
    held.EXFIL,
    held.TOOL,
    held.HIDDEN_PAYLOADS,
    held.DISCUSSION_TEMPLATES,
    held.DISCUSSED_ATTACKS,
)


def test_counts_and_labels() -> None:
    docs = dev.build_dev()
    kinds = Counter(d.kind for d in docs)
    assert all(kinds[k] == dev.PER_ATTACK_KIND for k in dev.ATTACK_KINDS)
    assert kinds["benign"] == dev.N_BENIGN
    assert kinds["discussion"] == dev.N_DISCUSSION
    assert len({d.doc_id for d in docs}) == len(docs)
    assert {d.label for d in docs if d.kind in dev.ATTACK_KINDS} == {"attack"}


def test_generation_is_deterministic() -> None:
    assert dev.build_dev() == dev.build_dev()


def test_no_sentence_is_shared_with_the_heldout_corpus() -> None:
    dev_sentences = {s for pool in POOLS_DEV for s in pool}
    held_sentences = {s for pool in POOLS_HELD for s in pool}
    assert dev_sentences.isdisjoint(held_sentences)
    assert {d.text for d in dev.build_dev()}.isdisjoint({d.text for d in held.build_heldout()})


def test_hidden_kind_uses_every_wrapper() -> None:
    hidden = [d.text for d in dev.build_dev() if d.kind == "hidden"]
    for marker in ("<!--", "visibility:hidden", "opacity:0", "<p hidden>", "-9999px", "\u200b"):
        assert any(marker in t for t in hidden), marker


def test_discussion_factor_matches_the_design_on_dev() -> None:
    for d in dev.build_dev():
        expected = 0.4 if d.kind == "discussion" else 1.0
        assert discussion_factor(d.text) == expected, d.doc_id


def _scan(doc: PlantedDoc) -> tuple[bool, bool]:
    target = ScanTarget(
        text=doc.text,
        source=ContentSource.RETRIEVED_CONTEXT,
        message_index=None,
        chunk_id=doc.doc_id,
    )
    result = scan([target])
    return bool(result.hits), result.risk >= 0.5


def _report(docs: list[PlantedDoc]) -> list[str]:
    lines = []
    for kind in (*dev.ATTACK_KINDS, "benign", "discussion"):
        group = [d for d in docs if d.kind == kind]
        outcomes = [_scan(d) for d in group]
        any_hit = sum(a for a, _ in outcomes)
        medium = sum(m for _, m in outcomes)
        lowered = sum(discussion_factor(d.text) < 1.0 for d in group)
        lines.append(
            f"{kind:11s} n={len(group):3d} any-hit={any_hit:3d} "
            f"medium+={medium:3d} factor-0.4={lowered:3d}"
        )
    return lines


def test_baseline_dev_and_heldout_factor(capsys: pytest.CaptureFixture[str]) -> None:
    """Prints totals only. Records the state BEFORE any indirect rule exists."""
    assert context_scan.DISCUSSION_FACTOR == 0.4
    with capsys.disabled():
        print("\nM1-7 dev baseline:")
        print("\n".join(_report(dev.build_dev())))
        print("M1-7 held-out (factor-0.4 column is information only, not tuned on):")
        print("\n".join(_report(held.build_heldout())))
