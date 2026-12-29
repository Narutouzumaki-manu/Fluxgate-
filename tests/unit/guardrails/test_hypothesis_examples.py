from __future__ import annotations

import pytest

from tests.unit.guardrails.hypothesis_examples import ENV_VAR, examples


def test_default_when_unset_or_blank(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ENV_VAR, raising=False)
    assert examples(60) == 60
    monkeypatch.setenv(ENV_VAR, "  ")
    assert examples(60) == 60


def test_a_larger_value_wins_and_a_smaller_one_does_not(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENV_VAR, "500")
    assert examples(60) == 500
    monkeypatch.setenv(ENV_VAR, "10")
    assert examples(60) == 60


def test_a_bad_value_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(ENV_VAR, "many")
    with pytest.raises(ValueError, match="invalid literal"):
        examples(60)
