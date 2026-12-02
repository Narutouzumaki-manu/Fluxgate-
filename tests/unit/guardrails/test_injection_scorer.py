"""Tests for noisy-OR injection risk aggregation."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from guardrails.injection.rules import RULES_BY_ID, RuleCategory
from guardrails.injection.scorer import RuleHit, aggregate, risk_level
from shared.contracts.enums import ContentSource, Severity


def _hit(
    rule_id: str = "INJ-0101",
    source: ContentSource = ContentSource.USER,
    **kwargs: object,
) -> RuleHit:
    return RuleHit(rule_id, source, 0, 10, **kwargs)  # type: ignore[arg-type]


def test_no_hits_means_zero_risk() -> None:
    result = aggregate([])
    assert result.risk == 0.0
    assert result.level is Severity.INFO
    assert result.hits == ()
    assert result.categories == frozenset()
    assert result.decoded is False


def test_single_user_hit_uses_rule_weight() -> None:
    assert aggregate([_hit()]).risk == pytest.approx(0.70)


def test_source_multipliers() -> None:
    assert aggregate([_hit(source=ContentSource.SYSTEM)]).risk == pytest.approx(0.35)
    assert aggregate([_hit(source=ContentSource.ASSISTANT)]).risk == pytest.approx(0.49)
    assert aggregate([_hit(source=ContentSource.TOOL)]).risk == pytest.approx(0.70)
    assert aggregate([_hit(source=ContentSource.RETRIEVED_CONTEXT)]).risk == pytest.approx(0.70)


def test_context_factor_scales_and_is_capped() -> None:
    assert aggregate([_hit(ctx_factor=0.4)]).risk == pytest.approx(0.28)
    assert aggregate([_hit(ctx_factor=3.0)]).risk == pytest.approx(0.95)


def test_same_rule_same_message_counts_once() -> None:
    assert aggregate([_hit(), _hit()]).risk == pytest.approx(0.70)


def test_same_rule_in_two_messages_counts_twice() -> None:
    result = aggregate([_hit(message_index=0), _hit(message_index=1)])
    assert result.risk == pytest.approx(1 - 0.3 * 0.3)
    assert len(result.hits) == 2


def test_same_rule_in_two_chunks_counts_twice() -> None:
    result = aggregate([_hit(chunk_id="a"), _hit(chunk_id="b")])
    assert len(result.hits) == 2


def test_duplicate_keeps_the_strongest_in_either_order() -> None:
    weak = _hit(ctx_factor=0.4)
    strong = _hit(ctx_factor=1.0)
    assert aggregate([weak, strong]).risk == pytest.approx(0.70)
    assert aggregate([strong, weak]).risk == pytest.approx(0.70)


def test_duplicate_tie_keeps_earlier_span() -> None:
    first = RuleHit("INJ-0101", ContentSource.USER, 3, 9)
    later = RuleHit("INJ-0101", ContentSource.USER, 20, 26)
    assert aggregate([later, first]).hits == (first,)


def test_two_categories_add_bonus() -> None:
    result = aggregate([_hit("INJ-0103"), _hit("INJ-0603")])
    assert result.risk == pytest.approx(1 - 0.55 * 0.65 + 0.10)
    assert result.categories == {RuleCategory.INSTRUCTION_OVERRIDE, RuleCategory.TOOL_ABUSE}


def test_same_category_gets_no_bonus() -> None:
    result = aggregate([_hit("INJ-0103"), _hit("INJ-0104")])
    assert result.risk == pytest.approx(1 - 0.55 * 0.60)


def test_decoded_adds_bonus_once() -> None:
    assert aggregate([_hit(decoded=True)]).risk == pytest.approx(0.80)
    two = aggregate(
        [
            _hit(decoded=True, message_index=0, ctx_factor=0.5),
            _hit(decoded=True, message_index=1, ctx_factor=0.5),
        ]
    )
    assert two.risk == pytest.approx(1 - 0.65 * 0.65 + 0.10)
    assert two.decoded is True


def test_obfuscated_adds_small_bonus_and_reports_category() -> None:
    result = aggregate([_hit(obfuscated=True)])
    assert result.risk == pytest.approx(0.75)
    assert result.categories == {RuleCategory.INSTRUCTION_OVERRIDE, RuleCategory.OBFUSCATION}


def test_obfuscation_category_does_not_trigger_multi_category_bonus() -> None:
    result = aggregate([_hit("INJ-0103", decoded=True, obfuscated=True)])
    assert result.risk == pytest.approx(0.45 + 0.10 + 0.05)
    assert result.categories == {RuleCategory.INSTRUCTION_OVERRIDE, RuleCategory.OBFUSCATION}


def test_risk_never_exceeds_one() -> None:
    hits = [_hit(rid, decoded=True) for rid in ("INJ-0101", "INJ-0201", "INJ-0301")]
    assert aggregate(hits).risk == 1.0


def test_hits_are_sorted_strongest_first() -> None:
    result = aggregate([_hit("INJ-0603"), _hit("INJ-0101"), _hit("INJ-0103")])
    probabilities = [h.probability for h in result.hits]
    assert probabilities == sorted(probabilities, reverse=True)


@pytest.mark.parametrize(
    ("risk", "level"),
    [
        (0.0, Severity.INFO),
        (0.2499, Severity.INFO),
        (0.25, Severity.LOW),
        (0.4999, Severity.LOW),
        (0.5, Severity.MEDIUM),
        (0.6999, Severity.MEDIUM),
        (0.7, Severity.HIGH),
        (0.8499, Severity.HIGH),
        (0.85, Severity.CRITICAL),
        (1.0, Severity.CRITICAL),
    ],
)
def test_risk_level_boundaries(risk: float, level: Severity) -> None:
    assert risk_level(risk) is level


def test_rule_hit_rejects_bad_input() -> None:
    with pytest.raises(ValueError, match="unknown rule"):
        RuleHit("INJ-9999", ContentSource.USER, 0, 1)
    with pytest.raises(ValueError, match="span"):
        RuleHit("INJ-0101", ContentSource.USER, 5, 2)
    with pytest.raises(ValueError, match="span"):
        RuleHit("INJ-0101", ContentSource.USER, -1, 2)
    with pytest.raises(ValueError, match="ctx_factor"):
        RuleHit("INJ-0101", ContentSource.USER, 0, 1, ctx_factor=-0.1)


hit_strategy = st.builds(
    RuleHit,
    rule_id=st.sampled_from(sorted(RULES_BY_ID)),
    source=st.sampled_from(list(ContentSource)),
    start=st.just(0),
    end=st.just(5),
    message_index=st.one_of(st.none(), st.integers(0, 3)),
    chunk_id=st.one_of(st.none(), st.sampled_from(["a", "b"])),
    decoded=st.booleans(),
    obfuscated=st.booleans(),
    ctx_factor=st.floats(min_value=0.0, max_value=2.0, allow_nan=False),
)


@given(
    st.lists(hit_strategy, max_size=8).flatmap(
        lambda hs: st.tuples(st.just(hs), st.permutations(hs))
    )
)
def test_order_of_hits_does_not_change_the_score(pair: tuple[list[RuleHit], list[RuleHit]]) -> None:
    original, shuffled = pair
    a, b = aggregate(original), aggregate(shuffled)
    assert (a.risk, a.level, a.categories, a.decoded) == (b.risk, b.level, b.categories, b.decoded)


@given(st.lists(hit_strategy, max_size=8), hit_strategy)
def test_adding_a_hit_never_lowers_risk(hits: list[RuleHit], extra: RuleHit) -> None:
    before = aggregate(hits).risk
    after = aggregate([*hits, extra]).risk
    assert 0.0 <= before <= 1.0
    assert after >= before - 1e-12
    assert after <= 1.0
