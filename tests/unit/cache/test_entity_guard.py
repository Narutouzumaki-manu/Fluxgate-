from __future__ import annotations

import pytest

from cache.entity_guard import GuardReason, entity_guard_mismatch


@pytest.mark.parametrize(
    ("query", "cached"),
    [
        ("What is the capital of France?", "Which city is the capital of France?"),
        ("how do I reset my password", "How can I reset my password?"),
        ("Tell me about NASA missions", "Tell me about Nasa missions"),
        ("It is. What is Paris?", "It is. Which is Paris?"),
        ("intro\nWhat is it", "intro\nWhich is it"),
        ("I don't like it", "I do not like it"),
        ("I don\u2019t like it", "I do not like it"),
        ("It is not not true", "It is true"),
        ("", ""),
    ],
)
def test_paraphrases_pass(query: str, cached: str) -> None:
    assert entity_guard_mismatch(query, cached) is None


@pytest.mark.parametrize(
    ("query", "cached", "reason"),
    [
        ("Explain page 2", "Explain page 3", GuardReason.NUMBERS),
        ("Add 3.5 cups", "Add 3,5 cups", GuardReason.NUMBERS),
        ("Explain it", "Explain it in 5 steps", GuardReason.NUMBERS),
        ("Capital of France", "Capital of Germany", GuardReason.ENTITIES),
        ("Is it safe to go", "Is it safe to go to Paris", GuardReason.ENTITIES),
        ("Is it safe?", "Is it not safe?", GuardReason.NEGATION),
        ("Can I do it", "I can't do it", GuardReason.NEGATION),
        ("Do it without sugar", "Do it with sugar", GuardReason.NEGATION),
        ("It cannot work", "It can work", GuardReason.NEGATION),
    ],
)
def test_meaning_changes_are_caught(query: str, cached: str, reason: GuardReason) -> None:
    assert entity_guard_mismatch(query, cached) == reason


def test_numbers_are_checked_before_entities_before_negation() -> None:
    assert entity_guard_mismatch("Not in Paris 1", "In Berlin 2") == GuardReason.NUMBERS
    assert entity_guard_mismatch("Not in Paris", "In Berlin") == GuardReason.ENTITIES
