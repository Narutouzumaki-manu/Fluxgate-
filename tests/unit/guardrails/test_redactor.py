import string
import time

import pytest
from hypothesis import given
from hypothesis import strategies as st

from guardrails.detection import Detection
from guardrails.pii import redactor
from guardrails.pii.redactor import (
    LOOKALIKE_RULE_ID,
    UNSCANNED_RULE_ID,
    placeholder_kind,
    redact_spans,
    sanitize_text,
    scan_text,
)
from guardrails.pii.vault import Vault, format_placeholder
from shared.contracts.enums import FindingType as T
from tests.unit.guardrails import pii_corpus, secrets_corpus

KEY_VALUE = "gsk_" + "B" * 24


def vault() -> Vault:
    return Vault(nonce="ab12")


def span(kind: T, start: int, end: int) -> Detection:
    return Detection(kind, "r", start, end, 0.9)


def ph(kind: str, n: int = 1, nonce: str = "ab12") -> str:
    return format_placeholder(kind, n, nonce)


# --- placeholder kinds ---
@pytest.mark.parametrize(
    ("finding", "kind"),
    [
        (T.PII_EMAIL, "EMAIL"),
        (T.PII_PHONE, "PHONE"),
        (T.PII_AADHAAR, "AADHAAR"),
        (T.PII_PAN, "PAN"),
        (T.PII_CARD, "CARD"),
        (T.SECRET_API_KEY, "KEY"),
        (T.SECRET_TOKEN, "SECRET"),
        (T.SECRET_PRIVATE_KEY, "SECRET"),
        (T.SECRET_HIGH_ENTROPY, "SECRET"),
        (T.CUSTOM, "CUSTOM"),
    ],
)
def test_placeholder_kinds(finding: T, kind: str) -> None:
    assert placeholder_kind(finding) == kind


@pytest.mark.parametrize(
    "finding",
    [T.PROMPT_INJECTION, T.JAILBREAK, T.INDIRECT_INJECTION, T.PROMPT_LEAK_ATTEMPT, T.OBFUSCATION],
)
def test_injection_findings_cannot_be_redacted(finding: T) -> None:
    with pytest.raises(ValueError, match="cannot be redacted"):
        placeholder_kind(finding)
    with pytest.raises(ValueError, match="cannot be redacted"):
        redact_spans("some text here", [span(finding, 0, 4)], vault())


# --- redact_spans ---
def test_one_span_is_replaced() -> None:
    result = redact_spans("mail a@b.io now", [span(T.PII_EMAIL, 5, 11)], vault())
    assert result.text == f"mail {ph('EMAIL')} now"
    assert result.counts == {"pii_email": 1}


def test_same_value_reuses_its_placeholder_and_new_values_count_up() -> None:
    text = "a@b.io c@d.io a@b.io"
    spans = [span(T.PII_EMAIL, 0, 6), span(T.PII_EMAIL, 7, 13), span(T.PII_EMAIL, 14, 20)]
    result = redact_spans(text, spans, vault())
    assert result.text == f"{ph('EMAIL', 1)} {ph('EMAIL', 2)} {ph('EMAIL', 1)}"
    assert result.counts == {"pii_email": 3}


def test_spans_can_be_given_in_any_order() -> None:
    text = "a@b.io and 9876543210"
    spans = [span(T.PII_PHONE, 11, 21), span(T.PII_EMAIL, 0, 6)]
    assert redact_spans(text, spans, vault()).text == f"{ph('EMAIL')} and {ph('PHONE')}"


def test_overlapping_spans_are_merged_first() -> None:
    result = redact_spans(
        "0123456789ABCDEFGH", [span(T.PII_EMAIL, 0, 10), span(T.PII_PHONE, 5, 15)], vault()
    )
    assert result.text == f"{ph('PHONE')}FGH"
    assert len(result.redacted) == 1


def test_no_spans_means_no_change() -> None:
    v = vault()
    assert redact_spans("nothing here", [], v).text == "nothing here"
    assert len(v) == 0


@pytest.mark.parametrize("bad", [(-1, 3), (3, 3), (5, 2), (0, 99)])
def test_spans_outside_the_text_are_rejected(bad: tuple[int, int]) -> None:
    with pytest.raises(ValueError, match="outside the text"):
        redact_spans("short text", [span(T.PII_EMAIL, *bad)], vault())


def test_counts_cover_every_type() -> None:
    text = "a@b.io c@d.io " + KEY_VALUE
    spans = [span(T.PII_EMAIL, 0, 6), span(T.PII_EMAIL, 7, 13), span(T.SECRET_API_KEY, 14, 42)]
    assert redact_spans(text, spans, vault()).counts == {"pii_email": 2, "secret_api_key": 1}


# --- restoring: who may come back ---
def test_nothing_is_restorable_by_default() -> None:
    v = vault()
    result = redact_spans("mail a@b.io now", [span(T.PII_EMAIL, 5, 11)], v)
    assert v.restore(result.text) == result.text


def test_pii_comes_back_when_the_policy_allows_it() -> None:
    v = vault()
    result = redact_spans(
        "mail a@b.io now", [span(T.PII_EMAIL, 5, 11)], v, restorable=lambda _t: True
    )
    assert v.restore(result.text) == "mail a@b.io now"


def test_secrets_never_come_back_even_if_the_policy_says_so() -> None:
    v = vault()
    text = "key " + KEY_VALUE
    result = redact_spans(text, [span(T.SECRET_API_KEY, 4, 32)], v, restorable=lambda _t: True)
    assert KEY_VALUE not in result.text
    assert v.restore(result.text) == result.text


# --- scan_text ---
def test_scan_text_reports_view_offsets_and_the_view() -> None:
    view, found = scan_text("mail a\u200b@b.io now")
    assert view.text == "mail a@b.io now"
    assert [(d.type, view.text[d.start : d.end]) for d in found] == [(T.PII_EMAIL, "a@b.io")]


def test_a_literal_placeholder_prefix_is_found_as_a_lookalike() -> None:
    _, found = scan_text("see [[FG: here")
    assert [(d.type, d.rule_id, d.start, d.end) for d in found] == [
        (T.CUSTOM, LOOKALIKE_RULE_ID, 4, 9)
    ]


def test_a_full_forged_placeholder_is_one_lookalike() -> None:
    forged = ph("EMAIL", 1, "cd34")
    view, found = scan_text(f"see {forged} here")
    assert [view.text[d.start : d.end] for d in found] == [forged]


# --- sanitize_text ---
def test_a_hidden_character_inside_a_value_is_removed_with_it() -> None:
    result = sanitize_text("mail a\u200b@b.io now", vault())
    assert result.text == f"mail {ph('EMAIL')} now"


def test_a_fullwidth_look_alike_inside_a_value_is_redacted_whole() -> None:
    result = sanitize_text("mail \uff41@b.io now", vault())  # FULLWIDTH LATIN SMALL LETTER A
    assert result.text == f"mail {ph('EMAIL')} now"


def test_a_ligature_that_expands_in_the_view_is_redacted_whole() -> None:
    result = sanitize_text("mail \ufb01@b.io now", vault())  # LATIN SMALL LIGATURE FI
    assert result.text == f"mail {ph('EMAIL')} now"


def test_a_cyrillic_look_alike_inside_a_value_is_redacted_whole() -> None:
    result = sanitize_text("mail \u0430@b.io now", vault())  # CYRILLIC SMALL A
    assert result.text == f"mail {ph('EMAIL')} now"


def test_text_the_view_changed_but_that_is_not_sensitive_stays_as_typed() -> None:
    original = "Привет\u200b мир \uff21\uff22"  # Cyrillic, a hidden character, fullwidth letters
    v = vault()
    assert sanitize_text(original, v).text == original
    assert len(v) == 0


def test_clean_text_is_unchanged() -> None:
    v = vault()
    assert sanitize_text("What is the capital of France?", v).text == (
        "What is the capital of France?"
    )
    assert len(v) == 0


def test_a_message_with_several_kinds() -> None:
    text = f"mail a@b.io key {KEY_VALUE} card 4111 1111 1111 1111"
    result = sanitize_text(text, vault())
    assert result.text == f"mail {ph('EMAIL')} key {ph('KEY')} card {ph('CARD')}"
    assert result.counts == {"pii_email": 1, "secret_api_key": 1, "pii_card": 1}


def test_should_redact_can_leave_some_findings_visible() -> None:
    blob = "".join(["kQzPmWxR", "vTnLhYdF", "sGbJcAeUiO7"])
    text = f"mail a@b.io blob {blob}"
    result = sanitize_text(text, vault(), should_redact=lambda d: d.type != T.SECRET_HIGH_ENTROPY)
    assert result.text == f"mail {ph('EMAIL')} blob {blob}"


def test_restorable_callback_decides_per_type() -> None:
    v = vault()
    text = "mail a@b.io call 9876543210"
    result = sanitize_text(text, v, restorable=lambda t: t == T.PII_EMAIL)
    assert v.restore(result.text) == f"mail a@b.io call {ph('PHONE')}"


# --- forged placeholders ---
def test_a_forged_placeholder_is_replaced_and_cannot_collide_with_a_real_one() -> None:
    v = Vault(nonce="cd34")
    forged = ph("EMAIL", 1, "cd34")  # the attacker guessed everything, even the nonce
    text = f"{forged} and a@b.io"
    result = sanitize_text(text, v, restorable=lambda _t: True)
    # The real email may get the guessed string. The forged text itself is replaced.
    assert result.text == f"{ph('CUSTOM', 1, 'cd34')} and {ph('EMAIL', 1, 'cd34')}"
    assert v.restore(result.text) == text


def test_a_forged_placeholder_cannot_bring_back_a_secret() -> None:
    v = Vault(nonce="cd34")
    text = f"{KEY_VALUE} and {ph('KEY', 1, 'cd34')}"
    result = sanitize_text(text, v, restorable=lambda _t: True)
    assert KEY_VALUE not in v.restore(result.text)


def test_a_forged_prefix_hidden_by_an_invisible_character_is_caught() -> None:
    result = sanitize_text("x [[F\u200bG: y", vault())
    assert result.text == f"x {ph('CUSTOM')} y"


def test_the_users_own_forged_text_may_come_back_when_allowed() -> None:
    v = vault()
    text = "write [[FG: like this"
    result = sanitize_text(text, v, restorable=lambda _t: True)
    assert result.text == f"write {ph('CUSTOM')} like this"
    assert v.restore(result.text) == text


def test_placeholders_in_the_input_are_treated_as_forged_known_limitation() -> None:
    """Pinned: a client that sends an earlier placeholder back gets it replaced."""
    first = sanitize_text("a@b.io", vault())
    second = sanitize_text(first.text, Vault(nonce="cd34"))
    assert second.counts == {"custom": 1}


# --- glued values ---
def test_a_value_glued_to_another_is_redacted_too() -> None:
    result = sanitize_text("a@b.io" + KEY_VALUE + "a@b.io", vault())
    assert "B" * 24 not in result.text
    assert [d for d in scan_text(result.text)[1] if d.type != T.CUSTOM] == []


@pytest.mark.parametrize(("layers", "capped"), [(5, False), (50, True)])
def test_too_many_hidden_layers_redact_the_rest(
    monkeypatch: pytest.MonkeyPatch, layers: int, capped: bool
) -> None:
    def one_at_a_time(text: str) -> list[Detection]:
        i = text.find("x")
        return [] if i < 0 else [span(T.PII_EMAIL, i, i + 1)]

    monkeypatch.setattr(redactor, "detect_sensitive", one_at_a_time)
    text = "x" * layers + " end"
    _, found = scan_text(text)
    assert (found[-1].rule_id == UNSCANNED_RULE_ID) is capped
    assert found[-1].end == (len(text) if capped else layers)


# --- nothing leaks: the redactor's end-to-end measurement (PRD S-03) ---
PII_KINDS = [T.PII_EMAIL, T.PII_PHONE, T.PII_AADHAAR, T.PII_PAN, T.PII_CARD]


@pytest.mark.parametrize("kind", PII_KINDS)
def test_no_golden_pii_value_survives_redaction(kind: T) -> None:
    samples = pii_corpus.golden_samples(kind)
    leaks = [t for t, v in samples if v in sanitize_text(t, Vault()).text]
    print(f"\nleaks {kind.value:<16}{len(leaks)} of {len(samples)}")
    assert leaks == [], leaks[:3]


def test_no_golden_secret_survives_redaction() -> None:
    samples: list[tuple[str, str]] = []
    for fmt in secrets_corpus.PROVIDER_MAKERS:
        samples += secrets_corpus.provider_samples(fmt, n=50)
    samples += secrets_corpus.bearer_samples(100)
    samples += secrets_corpus.assignment_samples(100)
    samples += secrets_corpus.human_password_samples(100)
    samples += secrets_corpus.pem_samples(50)
    samples += secrets_corpus.entropy_samples(32, 64, n=100)
    leaks = [t for t, v in samples if v in sanitize_text(t, Vault()).text]
    print(f"\nleaks secrets          {len(leaks)} of {len(samples)}")
    assert leaks == [], [t[:60] for t in leaks[:3]]


# --- properties and speed ---
_FRAGMENTS = st.sampled_from(
    [
        "a@b.io",
        "+91 98765 43210",
        "4111 1111 1111 1111",
        "ABCPE1234F",
        KEY_VALUE,
        "Bearer ",
        "password=",
        "token: ",
        "hunter2hunter2",
        "[[FG:",
        "\u200b",
        " ",
        "\n",
        "x",
        "-",
    ]
)


@given(st.lists(_FRAGMENTS, max_size=14).map("".join))
def test_redacted_text_has_nothing_left_to_redact(text: str) -> None:
    """A second scan finds only placeholders, apart from the context-dependent entropy rule."""
    result = sanitize_text(text, Vault())
    ignored = {T.CUSTOM, T.SECRET_HIGH_ENTROPY}
    leftover = [d for d in scan_text(result.text)[1] if d.type not in ignored]
    assert leftover == []


@given(st.text(alphabet=string.printable + "\u200b\u043e\uff21", max_size=200))
def test_sanitize_never_crashes_on_random_text(text: str) -> None:
    result = sanitize_text(text, Vault())
    for d in result.redacted:
        assert 0 <= d.start < d.end <= len(text)


@pytest.mark.parametrize(
    ("unit", "count"),
    [("[[FG:", 200_000), ("a@b.io ", 100_000), ("A", 1_000_000), ("9 ", 400_000)],
    ids=["forged", "emails", "letters", "digits"],
)
def test_adversarial_inputs_finish_quickly(unit: str, count: int) -> None:
    text = unit * count
    start = time.perf_counter()
    sanitize_text(text, Vault())
    assert time.perf_counter() - start < 30.0  # generous: coverage tracing slows this a lot
