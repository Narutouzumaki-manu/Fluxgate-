import string

from hypothesis import given, settings
from hypothesis import strategies as st

from guardrails.pii.vault import PLACEHOLDER_RE, Vault, format_placeholder
from guardrails.response_text import redact_response_text
from shared.contracts.enums import FindingType as T

NEW_EMAIL = "bob.smith@example.org"  # an address the model produced on its own
USER_EMAIL = "priya.k@example.com"  # an address the user sent, so it is in the vault
CARD = "4111 1111 1111 1111"  # a public test number
KEY_VALUE = "gsk_" + "B" * 24  # fake, built from pieces


def kinds(text: str) -> list[str]:
    return [m["kind"] for m in PLACEHOLDER_RE.finditer(text)]


def test_clean_and_empty_text_are_unchanged() -> None:
    vault = Vault()
    assert redact_response_text("", vault).text == ""
    plain = "The capital of France is Paris."
    result = redact_response_text(plain, vault)
    assert result.text == plain
    assert result.redacted == ()
    assert len(vault) == 0


def test_a_new_value_in_the_answer_is_hidden_with_a_non_restorable_placeholder() -> None:
    vault = Vault()
    result = redact_response_text(f"Contact {NEW_EMAIL} for details", vault)
    assert NEW_EMAIL not in result.text
    assert kinds(result.text) == ["EMAIL"]
    assert vault.restore(result.text) == result.text  # it never comes back


def test_a_new_secret_is_hidden_and_offsets_refer_to_the_input() -> None:
    text = f"key {KEY_VALUE} end"
    result = redact_response_text(text, Vault())
    assert KEY_VALUE not in result.text
    assert kinds(result.text) == ["KEY"]
    assert [(d.type, text[d.start : d.end]) for d in result.redacted] == [
        (T.SECRET_API_KEY, KEY_VALUE)
    ]


def test_a_restorable_placeholder_comes_back_and_is_not_hidden_again() -> None:
    vault = Vault()
    p = vault.placeholder_for("EMAIL", USER_EMAIL, restorable=True)
    result = redact_response_text(f"I will write to {p} now", vault)
    assert result.text == f"I will write to {USER_EMAIL} now"
    assert result.redacted == ()  # the restored email was not scanned again


def test_a_non_restorable_placeholder_stays_as_it_is() -> None:
    vault = Vault()
    p = vault.placeholder_for("KEY", KEY_VALUE, restorable=False)
    assert redact_response_text(f"the key is {p}", vault).text == f"the key is {p}"


def test_placeholders_the_model_made_up_are_left_alone_and_not_treated_as_forged() -> None:
    vault = Vault(nonce="ab12")
    vault.placeholder_for("EMAIL", USER_EMAIL, restorable=True)
    unknown = format_placeholder("EMAIL", 9, "ab12")
    foreign = format_placeholder("EMAIL", 1, "cd34")
    text = f"{unknown} and {foreign}"
    result = redact_response_text(text, vault)
    assert result.text == text
    assert result.redacted == ()
    assert len(vault) == 1  # nothing new was issued


def test_new_findings_and_restores_in_the_same_answer() -> None:
    vault = Vault()
    p = vault.placeholder_for("EMAIL", USER_EMAIL, restorable=True)
    result = redact_response_text(f"{p} / {NEW_EMAIL} / {CARD}", vault)
    parts = result.text.split(" / ")
    assert parts[0] == USER_EMAIL
    assert kinds(parts[1]) == ["EMAIL"]
    assert kinds(parts[2]) == ["CARD"]


def test_a_value_with_a_hidden_character_is_hidden_whole() -> None:
    result = redact_response_text("mail bob\u200b.smith@example.org now", Vault())
    assert kinds(result.text) == ["EMAIL"]
    assert "example.org" not in result.text


def test_should_redact_can_leave_a_finding_visible() -> None:
    text = f"{NEW_EMAIL} {KEY_VALUE}"
    result = redact_response_text(text, Vault(), should_redact=lambda d: d.type != T.PII_EMAIL)
    assert NEW_EMAIL in result.text
    assert KEY_VALUE not in result.text


def test_the_same_new_value_gets_the_same_placeholder() -> None:
    result = redact_response_text(f"{NEW_EMAIL} and again {NEW_EMAIL}", Vault())
    found = [m.group(0) for m in PLACEHOLDER_RE.finditer(result.text)]
    assert len(found) == 2
    assert found[0] == found[1]


_FRAGMENTS = st.sampled_from([NEW_EMAIL, CARD, KEY_VALUE, "hello", " ", "\n", "world", ".", "-"])


@settings(deadline=None, max_examples=60)
@given(st.lists(_FRAGMENTS, max_size=12).map("".join))
def test_no_new_value_survives_and_restorable_placeholders_always_return(text: str) -> None:
    vault = Vault()
    p = vault.placeholder_for("EMAIL", USER_EMAIL, restorable=True)
    result = redact_response_text(f"{text} {p}", vault)
    assert NEW_EMAIL not in result.text
    assert CARD not in result.text
    assert KEY_VALUE not in result.text
    assert result.text.endswith(USER_EMAIL)


@given(st.text(alphabet=string.printable, max_size=200))
def test_random_text_never_crashes_and_offsets_are_in_range(text: str) -> None:
    result = redact_response_text(text, Vault())
    for d in result.redacted:
        assert 0 <= d.start < d.end <= len(text)
