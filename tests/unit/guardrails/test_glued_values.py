"""Values glued to other text or to each other must still be hidden."""

import pytest

from guardrails.pii.redactor import sanitize_text
from guardrails.pii.vault import Vault

EMAIL = "bob.smith@example.org"
CARD = "4111 1111 1111 1111"  # a public test number
KEY = "gsk_" + "B" * 24  # fake, built from pieces


@pytest.mark.parametrize(
    "values",
    [
        (EMAIL, EMAIL, KEY),
        (CARD, CARD),
        (CARD.replace(" ", ""), CARD.replace(" ", "")),
        ("hello", CARD),
        (CARD, "hello"),
        ("hello", KEY),
        (KEY, KEY),
        (KEY, CARD),
        (KEY, KEY, EMAIL, EMAIL),
    ],
)
def test_glued_values_are_hidden(values: tuple[str, ...]) -> None:
    result = sanitize_text("".join(values), Vault()).text
    for value in (EMAIL, CARD, CARD.replace(" ", ""), KEY, "B" * 24):
        assert value not in result
