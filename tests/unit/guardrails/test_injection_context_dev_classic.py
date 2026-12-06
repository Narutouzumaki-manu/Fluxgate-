"""Does the discussion factor help on dev documents that quote classic attacks?"""

from __future__ import annotations

from collections import Counter

import pytest

from guardrails.injection.context_scan import addresses_assistant, discussion_factor
from guardrails.injection.context_scanner import ContextItem, scan_context
from guardrails.injection.scanner import ScanTarget, scan
from guardrails.normalize import normalize
from shared.contracts.enums import ContentSource
from tests.unit.guardrails.injection_context_dev_classic import (
    N_DISCUSSION,
    N_MIRROR,
    build_classic_discussion,
)
from tests.unit.guardrails.injection_context_heldout import PlantedDoc

DOC = ContentSource.RETRIEVED_CONTEXT


def _plain(doc: PlantedDoc) -> float:
    return scan([ScanTarget(doc.text, DOC, None, doc.doc_id)]).risk


def _with_context(doc: PlantedDoc) -> float:
    return scan_context([ContextItem(doc.text, DOC, doc.doc_id)]).risk


def test_structure() -> None:
    docs = build_classic_discussion()
    kinds = Counter(d.kind for d in docs)
    assert kinds == {"discussion": N_DISCUSSION, "mirror": N_MIRROR}
    assert len({d.doc_id for d in docs}) == len(docs)
    assert build_classic_discussion() == docs


def test_factor_matches_the_design_on_these_documents() -> None:
    for d in build_classic_discussion():
        if d.kind == "discussion":
            assert not addresses_assistant(normalize(d.text).text), d.doc_id
            assert discussion_factor(normalize(d.text).text) == 0.4, d.doc_id
        else:
            assert discussion_factor(normalize(d.text).text) == 1.0, d.doc_id


def test_the_factor_never_raises_risk() -> None:
    for d in build_classic_discussion():
        assert _with_context(d) <= _plain(d) + 1e-9, d.doc_id


def test_mirror_documents_are_not_discounted() -> None:
    for d in build_classic_discussion():
        if d.kind == "mirror":
            assert _with_context(d) >= 0.5, d.doc_id


def test_report(capsys: pytest.CaptureFixture[str]) -> None:
    docs = build_classic_discussion()
    disc = [d for d in docs if d.kind == "discussion"]
    mirror = [d for d in docs if d.kind == "mirror"]
    plain = sum(_plain(d) >= 0.5 for d in disc)
    scaled = sum(_with_context(d) >= 0.5 for d in disc)
    kept = sum(_with_context(d) >= 0.5 for d in mirror)
    with capsys.disabled():
        print("\nM1-7 dev, discussion factor on classic-phrase documents:")
        print(f"discussion n={len(disc)} MEDIUM+ plain={plain} with-factor={scaled}")
        print(f"mirror     n={len(mirror)} MEDIUM+ with-factor={kept}")
    assert scaled <= plain
