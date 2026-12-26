"""Tests for the oversize helpers (M1-8 step 5a)."""

from __future__ import annotations

from pathlib import Path

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from guardrails.decision import decide
from guardrails.oversize import (
    OVERSIZE_RULE_ID,
    is_oversize,
    oversize_finding,
    scan_budget,
    shrink_to_budget,
)
from guardrails.policy import load_policy
from shared.contracts.enums import Decision, FindingType, RedactionAction, Severity
from shared.contracts.guardrails import GuardrailPolicy

POLICIES_DIR = Path(__file__).resolve().parents[3] / "config" / "policies"
DEFAULT = load_policy("default", POLICIES_DIR)
STRICT = load_policy("strict", POLICIES_DIR)


def _policy(limit: int, on_oversize: Decision) -> GuardrailPolicy:
    return GuardrailPolicy(name="t", version="v", max_inspect_chars=limit, on_oversize=on_oversize)


def test_the_shipped_policies_use_the_expected_limits() -> None:
    assert DEFAULT.max_inspect_chars == 200_000
    assert DEFAULT.on_oversize is Decision.WARN
    assert STRICT.on_oversize is Decision.BLOCK
    assert scan_budget(DEFAULT) == 150_000
    assert scan_budget(_policy(1000, Decision.WARN)) == 750


def test_the_oversize_boundary_is_greater_than() -> None:
    assert not is_oversize(200_000, DEFAULT)
    assert is_oversize(200_001, DEFAULT)
    assert not is_oversize(0, DEFAULT)


def test_texts_within_the_budget_are_returned_unchanged() -> None:
    texts = ["abc", "defgh"]
    assert shrink_to_budget(texts, 8) == texts
    assert shrink_to_budget([], 0) == []
    assert shrink_to_budget([""], 0) == [""]


def test_a_negative_budget_is_rejected() -> None:
    with pytest.raises(ValueError, match="budget"):
        shrink_to_budget(["a"], -1)


def test_a_zero_budget_empties_every_text() -> None:
    assert shrink_to_budget(["abc", "de"], 0) == ["", ""]


def test_short_texts_stay_whole_and_long_ones_share_the_rest() -> None:
    texts = ["a" * 10, "b" * 1000, "c" * 1000]
    out = shrink_to_budget(texts, 600)
    assert out[0] == texts[0]  # a small text is never cut by a huge neighbour
    assert out[1] == "b" * 196 + " " + "b" * 99
    assert out[2] == "c" * 196 + " " + "c" * 99


def test_the_head_and_the_tail_survive() -> None:
    text = "HEAD" + "m" * 2000 + "TAIL"
    (out,) = shrink_to_budget([text], 300)
    assert out.startswith("HEAD")
    assert out.endswith("TAIL")
    assert len(out) == 301


def test_pinned_limit_the_middle_of_a_cut_text_is_not_kept() -> None:
    # PINNED LIMIT: an instruction in the middle of a huge text is not injection-scanned.
    text = "HEAD" + "m" * 2000 + "NEEDLE" + "m" * 2000 + "TAIL"
    (out,) = shrink_to_budget([text], 300)
    assert "NEEDLE" not in out


def test_the_input_texts_are_not_modified() -> None:
    texts = ["x" * 500, "y" * 500]
    before = list(texts)
    shrink_to_budget(texts, 100)
    assert texts == before


@given(st.lists(st.text(max_size=300), max_size=12), st.integers(min_value=0, max_value=600))
@example(
    texts=["0", "0", "000", "000", "00000", "000000", "000000000", "000000 0000"],
    budget=38,
)  # a cut text can equal its original when the join space matches: output is budget + 1
def test_the_output_size_is_bounded(texts: list[str], budget: int) -> None:
    out = shrink_to_budget(texts, budget)
    assert len(out) == len(texts)
    total = sum(len(t) for t in out)
    if sum(len(t) for t in texts) <= budget:
        assert total <= budget  # nothing is cut, so the budget holds exactly
    else:
        assert total <= budget + len(texts)  # each cut text may be one character over its share
    for before, after in zip(texts, out, strict=True):
        assert len(after) <= len(before)


@given(st.lists(st.text(max_size=300), max_size=12), st.integers(min_value=0, max_value=600))
def test_shrinking_is_deterministic_and_idempotent_within_budget(
    texts: list[str], budget: int
) -> None:
    assert shrink_to_budget(texts, budget) == shrink_to_budget(texts, budget)
    if sum(len(t) for t in texts) <= budget:
        assert shrink_to_budget(texts, budget) == texts


@pytest.mark.parametrize(
    ("on_oversize", "action", "decision"),
    [
        (Decision.ALLOW, RedactionAction.ALLOW, Decision.ALLOW),
        (Decision.WARN, RedactionAction.WARN, Decision.WARN),
        (Decision.BLOCK, RedactionAction.BLOCK, Decision.BLOCK),
    ],
)
def test_the_finding_follows_the_policy_and_decide_agrees(
    on_oversize: Decision, action: RedactionAction, decision: Decision
) -> None:
    policy = _policy(1000, on_oversize)
    finding = oversize_finding(5000, policy)
    assert finding.action is action
    assert decide(0.0, [finding], policy).decision is decision


def test_the_finding_describes_the_request_without_a_location_or_text() -> None:
    finding = oversize_finding(5000, _policy(1000, Decision.WARN))
    assert finding.type is FindingType.OBFUSCATION
    assert finding.rule_id == OVERSIZE_RULE_ID
    assert finding.severity is Severity.MEDIUM
    assert finding.confidence == 1.0
    assert finding.span is None
    assert finding.masked_preview is None
    assert finding.message_index is None
    assert finding.meta == {"truncated": "1", "chars": "5000", "limit": "1000"}


def test_the_strict_policy_blocks_an_oversize_request() -> None:
    finding = oversize_finding(300_000, STRICT)
    assert decide(0.0, [finding], STRICT).decision is Decision.BLOCK
