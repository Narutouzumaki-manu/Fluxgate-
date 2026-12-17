"""Tests for sanitize_extra_text (M1-8 step 5c-1)."""

from __future__ import annotations

from pathlib import Path

from guardrails.decision import decide
from guardrails.pii.vault import PLACEHOLDER_RE, Vault
from guardrails.policy import load_policy
from guardrails.sanitize import sanitize_extra_text, sanitize_request
from shared.contracts.enums import ContentSource, Decision, FindingType, RedactionAction
from shared.contracts.guardrails import GuardrailPolicy, TypePolicy
from shared.contracts.openai_models import ChatCompletionRequest, ChatMessage

A = RedactionAction
POLICIES_DIR = Path(__file__).resolve().parents[3] / "config" / "policies"
DEFAULT = load_policy("default", POLICIES_DIR)
STRICT = load_policy("strict", POLICIES_DIR)
EMAIL = "alice@example.com"
EMAIL_MASK = "a***@e*****.com"
CARD = "4111 1111 1111 1111"  # a public test card number
LOCATION = "semantic_query"


def _policy(action: RedactionAction) -> GuardrailPolicy:
    return GuardrailPolicy(
        name="t", version="v", pii={FindingType.PII_EMAIL: TypePolicy(action=action)}
    )


def _extra(text: str, policy: GuardrailPolicy = DEFAULT, vault: Vault | None = None):  # type: ignore[no-untyped-def]
    return sanitize_extra_text(text, policy, Vault() if vault is None else vault, location=LOCATION)


def test_a_clean_text_is_unchanged() -> None:
    result = _extra("What time does the shop open?")
    assert result.text == "What time does the shop open?"
    assert result.redaction_count == 0
    assert result.findings == ()


def test_an_email_is_hidden_counted_and_reported_without_a_position() -> None:
    result = _extra(f"Mail {EMAIL} please")
    assert EMAIL not in result.text
    assert result.redaction_count == 1
    (finding,) = result.findings
    assert finding.type is FindingType.PII_EMAIL
    assert finding.action is A.REDACT
    assert finding.source is ContentSource.USER
    assert finding.span is None
    assert finding.message_index is None
    assert finding.meta == {"location": LOCATION}
    assert finding.masked_preview == EMAIL_MASK


def test_the_same_value_gets_the_same_placeholder_as_in_the_messages() -> None:
    vault = Vault()
    request = ChatCompletionRequest(
        model="m", messages=[ChatMessage(role="user", content=f"Mail {EMAIL} please")]
    )
    sent = sanitize_request(request, DEFAULT, vault).request.messages[0].content
    from_message = PLACEHOLDER_RE.search(str(sent))
    from_query = PLACEHOLDER_RE.search(_extra(f"about {EMAIL}", vault=vault).text)
    assert from_message is not None
    assert from_query is not None
    assert from_message.group(0) == from_query.group(0)


def test_a_forged_placeholder_is_neutralized() -> None:
    forged = "[[FG:EMAIL:1:0000]]"
    result = _extra(f"look at {forged} now")
    assert forged not in result.text
    assert result.redaction_count == 1
    assert result.findings[0].type is FindingType.CUSTOM


def test_a_strict_card_is_a_block_finding_and_decide_blocks() -> None:
    result = _extra(f"Card {CARD} ok", STRICT)
    assert CARD not in result.text
    (finding,) = result.findings
    assert finding.action is A.BLOCK
    assert decide(0.0, result.findings, STRICT).decision is Decision.BLOCK


def test_a_warn_policy_leaves_the_value_visible_and_reports_it() -> None:
    text = f"Mail {EMAIL}"
    result = _extra(text, _policy(A.WARN))
    assert result.text == text
    assert result.redaction_count == 0
    (finding,) = result.findings
    assert finding.action is A.WARN
    assert finding.span is None


def test_an_allow_policy_reports_nothing() -> None:
    text = f"Mail {EMAIL}"
    result = _extra(text, _policy(A.ALLOW))
    assert result.text == text
    assert result.findings == ()


def test_the_vault_restores_only_what_the_policy_allows() -> None:
    restoring = GuardrailPolicy(
        name="r", version="v", pii={FindingType.PII_EMAIL: TypePolicy(restore_in_response=True)}
    )
    vault = Vault()
    result = _extra(f"Mail {EMAIL}", restoring, vault)
    assert vault.restore(result.text) == f"Mail {EMAIL}"


def test_findings_never_contain_raw_values() -> None:
    key = "gsk_" + "Zq4Mw7Hx" * 3
    result = _extra(f"{EMAIL} {CARD} {key}")
    blob = " ".join(f.model_dump_json() for f in result.findings)
    for raw in (EMAIL, CARD, key, "alice"):
        assert raw not in blob
    assert len(result.findings) == result.redaction_count


def test_counts_per_type_follow_the_hidden_values() -> None:
    result = _extra(f"{EMAIL} and {CARD}")
    assert result.counts == {"pii_email": 1, "pii_card": 1}
    assert _extra("nothing here").counts == {}
    assert _extra(f"Mail {EMAIL}", _policy(A.WARN)).counts == {}  # visible values are not counted
