import string
import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from guardrails.pii.vault import (
    KINDS,
    NONCE_LEN,
    PLACEHOLDER_PREFIX,
    PLACEHOLDER_RE,
    Vault,
    format_placeholder,
)
from shared.contracts.protocols import RedactionVault

EMAIL = "priya.k@example.com"
SECRET_VALUE = "".join(["Zq4Mw7Hx", "P2kL9sVd", "R6tY1cNb"])


def test_vault_satisfies_the_protocol() -> None:
    vault: RedactionVault = Vault()  # mypy checks the shape; no cast needed
    assert len(vault) == 0


# --- placeholder format (read from the constants, never hard-coded) -------------------------
def test_placeholders_match_the_format() -> None:
    vault = Vault()
    placeholder = vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    m = PLACEHOLDER_RE.fullmatch(placeholder)
    assert m is not None
    assert placeholder.startswith(PLACEHOLDER_PREFIX)
    assert (m["kind"], m["n"], m["nonce"]) == ("EMAIL", "1", vault.nonce)
    assert len(vault.nonce) == NONCE_LEN


def test_format_placeholder_round_trips_through_the_regex() -> None:
    for kind in sorted(KINDS):
        m = PLACEHOLDER_RE.fullmatch(format_placeholder(kind, 12, "ab12"))
        assert m is not None
        assert (m["kind"], m["n"], m["nonce"]) == (kind, "12", "ab12")


def test_every_kind_is_accepted_and_unknown_kinds_are_not() -> None:
    vault = Vault()
    for kind in KINDS:
        vault.placeholder_for(kind, "x", restorable=False)
    with pytest.raises(ValueError, match="unknown placeholder kind"):
        vault.placeholder_for("PASSPORT", "x", restorable=True)
    with pytest.raises(ValueError, match="unknown placeholder kind"):
        vault.placeholder_for("email", "x", restorable=True)


def test_nonce_is_fresh_for_every_vault_and_can_be_set() -> None:
    assert len({Vault().nonce for _ in range(50)}) > 1
    assert Vault(nonce="ab12").nonce == "ab12"
    for bad in ["", "abc", "ab123", "AB12", "zzzz", "ab 1"]:
        with pytest.raises(ValueError, match="nonce"):
            Vault(nonce=bad)


# --- numbering and reuse --------------------------------------------------------------------------
def test_same_value_gets_the_same_placeholder() -> None:
    vault = Vault()
    first = vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    assert vault.placeholder_for("EMAIL", EMAIL, restorable=True) == first
    assert len(vault) == 1


def test_different_values_get_different_placeholders_and_counters_are_per_kind() -> None:
    vault = Vault()
    parsed = []
    for kind, value in [
        ("EMAIL", "a@b.io"),
        ("EMAIL", "c@d.io"),
        ("PHONE", "9876543210"),
        ("EMAIL", "e@f.io"),
    ]:
        m = PLACEHOLDER_RE.fullmatch(vault.placeholder_for(kind, value, restorable=True))
        assert m is not None
        parsed.append((m["kind"], m["n"]))
    assert parsed == [("EMAIL", "1"), ("EMAIL", "2"), ("PHONE", "1"), ("EMAIL", "3")]
    assert len(vault) == 4


def test_non_restorable_values_are_also_reused() -> None:
    vault = Vault()
    first = vault.placeholder_for("KEY", SECRET_VALUE, restorable=False)
    assert vault.placeholder_for("KEY", SECRET_VALUE, restorable=False) == first
    assert len(vault) == 1


# --- restoring ------------------------------------------------------------------------------
def test_restorable_placeholders_come_back() -> None:
    vault = Vault()
    email = vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    phone = vault.placeholder_for("PHONE", "9876543210", restorable=True)
    text = f"write to {email}, then call {phone}. Again: {email}"
    assert vault.restore(text) == f"write to {EMAIL}, then call 9876543210. Again: {EMAIL}"


def test_non_restorable_placeholders_are_never_restored() -> None:
    vault = Vault()
    key = vault.placeholder_for("KEY", SECRET_VALUE, restorable=False)
    assert vault.restore(f"the key is {key}") == f"the key is {key}"


def test_mixed_restorable_and_non_restorable() -> None:
    vault = Vault()
    email = vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    key = vault.placeholder_for("KEY", SECRET_VALUE, restorable=False)
    assert vault.restore(f"{email} / {key}") == f"{EMAIL} / {key}"


def test_unknown_and_foreign_placeholders_are_left_alone() -> None:
    vault = Vault(nonce="ab12")
    vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    unknown_number = format_placeholder("EMAIL", 7, "ab12")
    foreign_nonce = format_placeholder("EMAIL", 1, "cd34")  # a forged placeholder
    unknown_kind = format_placeholder("PHONE", 1, "ab12")
    text = f"{unknown_number} {foreign_nonce} {unknown_kind}"
    assert vault.restore(text) == text


def test_restored_text_is_not_scanned_again() -> None:
    vault = Vault()
    first = vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    second = vault.placeholder_for("CUSTOM", first, restorable=True)  # a value that LOOKS like one
    assert vault.restore(second) == first  # one pass: the inner placeholder stays as text


def test_text_without_placeholders_is_unchanged() -> None:
    vault = Vault()
    vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    assert vault.restore("nothing to see") == "nothing to see"
    assert Vault().restore("nothing to see") == "nothing to see"


# --- the vault never leaks what it holds -------------------------------------------------------
def test_non_restorable_secrets_are_not_kept_in_memory() -> None:
    vault = Vault()
    vault.placeholder_for("KEY", SECRET_VALUE, restorable=False)
    assert SECRET_VALUE not in str(vars(vault))
    assert SECRET_VALUE not in repr(vault)


def test_repr_never_shows_restorable_values_either() -> None:
    vault = Vault()
    vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    assert EMAIL not in repr(vault)
    assert repr(vault) == "<Vault placeholders=1>"


def test_clear_empties_the_vault() -> None:
    vault = Vault()
    placeholder = vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    vault.clear()
    assert len(vault) == 0
    assert vault.restore(placeholder) == placeholder
    # numbering starts again after a clear
    again = vault.placeholder_for("EMAIL", EMAIL, restorable=True)
    assert PLACEHOLDER_RE.fullmatch(again) is not None


# --- properties ---------------------------------------------------------------------------------
_FILLER = st.text(alphabet=string.ascii_letters + string.digits + " .,\n", max_size=20)


@given(
    values=st.lists(st.text(min_size=1, max_size=30), min_size=1, max_size=8),
    filler=st.lists(_FILLER, min_size=9, max_size=9),
)
def test_restore_undoes_the_substitution_for_any_values(
    values: list[str], filler: list[str]
) -> None:
    vault = Vault()
    placeholders = [vault.placeholder_for("CUSTOM", v, restorable=True) for v in values]
    redacted = "".join(f + p for f, p in zip(filler, placeholders, strict=False))
    original = "".join(f + v for f, v in zip(filler, values, strict=False))
    assert vault.restore(redacted) == original


@given(st.lists(st.text(min_size=1, max_size=20), max_size=10))
def test_equal_values_share_a_placeholder_and_len_counts_distinct_values(
    values: list[str],
) -> None:
    vault = Vault()
    placeholders = [vault.placeholder_for("CUSTOM", v, restorable=True) for v in values]
    assert len(vault) == len(set(values))
    assert len(set(placeholders)) == len(set(values))


def test_adversarial_inputs_finish_quickly() -> None:
    vault = Vault(nonce="ab12")
    vault.placeholder_for("EMAIL", EMAIL, restorable=True)  # so restore really scans
    nasty = [
        "[[FG:" * 200_000,
        "[[FG:EMAIL:1:" * 77_000,
        "[[FG:EMAIL:1:ab12" * 58_000,  # never closed
        "[[FG:" + "A" * 1_000_000,
        "]]" * 500_000,
        format_placeholder("EMAIL", 1, "ab12") * 40_000,
    ]
    for text in nasty:
        start = time.perf_counter()
        vault.restore(text)
        assert time.perf_counter() - start < 2.0


def test_escape_is_applied_to_restored_values_only() -> None:
    vault = Vault(nonce="ab12")
    known = vault.placeholder_for("EMAIL", 'say "hi"', restorable=True)
    secret = vault.placeholder_for("KEY", SECRET_VALUE, restorable=False)
    unknown = format_placeholder("EMAIL", 9, "ab12")
    text = f"{known} {secret} {unknown}"
    out = vault.restore(text, escape=lambda v: v.upper())
    assert out == f'SAY "HI" {secret} {unknown}'


def test_without_escape_values_come_back_as_they_were() -> None:
    vault = Vault()
    known = vault.placeholder_for("EMAIL", 'say "hi"', restorable=True)
    assert vault.restore(known) == 'say "hi"'
