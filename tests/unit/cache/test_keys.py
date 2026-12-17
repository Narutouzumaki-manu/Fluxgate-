"""Tests for exact keys, compat hashes and the semantic query text (M1-9 step 2)."""

from __future__ import annotations

from typing import Any

import pytest

from cache.keys import (
    MAX_SEMANTIC_QUERY_CHARS,
    cache_scope_of,
    compat_hash,
    exact_key,
    make_exact_key,
    semantic_query_text,
)
from shared.contracts.openai_models import ChatCompletionRequest

SYSTEM = {"role": "system", "content": "s"}
Q1 = {"role": "user", "content": "q1"}
Q2 = {"role": "user", "content": "q2"}
BASE = [SYSTEM, Q1]


def _req(messages: list[dict[str, Any]] | None = None, **fields: Any) -> ChatCompletionRequest:
    base = {"model": "m", "messages": messages if messages is not None else BASE}
    return ChatCompletionRequest.model_validate({**base, **fields})


def _c(messages: list[dict[str, Any]] | None = None, **fields: Any) -> str:
    return compat_hash(_req(messages, **fields), "t1", "pv")


# ------------------------------------------------------------------ exact key


def test_the_exact_key_is_a_stable_sha256_hex() -> None:
    key = exact_key("t1", "pv", "", b"{}")
    assert key == exact_key("t1", "pv", "", b"{}")
    assert len(key) == 64
    assert set(key) <= set("0123456789abcdef")


@pytest.mark.parametrize(
    "other",
    [
        ("t2", "pv", "", b"{}"),
        ("t1", "pw", "", b"{}"),
        ("t1", "pv", "demo", b"{}"),
        ("t1", "pv", "", b"{ }"),
    ],
)
def test_every_part_of_the_exact_key_matters(other: tuple[str, str, str, bytes]) -> None:
    assert exact_key("t1", "pv", "", b"{}") != exact_key(*other)


def test_field_boundaries_cannot_be_shifted() -> None:
    assert exact_key("a", "bc", "", b"x") != exact_key("ab", "c", "", b"x")
    assert exact_key("a|b", "c", "", b"x") != exact_key("a", "b|c", "", b"x")
    assert exact_key("t", "p", "s", b"") != exact_key("t", "p", "", b"s")


def test_an_empty_tenant_is_rejected() -> None:
    with pytest.raises(ValueError, match="tenant"):
        exact_key("", "pv", "", b"{}")
    with pytest.raises(ValueError, match="tenant"):
        compat_hash(_req(), "", "pv")


def test_make_exact_key_ignores_stream_user_and_the_semantic_query() -> None:
    plain = make_exact_key(_req(), "t1", "pv")
    other = _req(
        stream=True,
        user="u1",
        fluxgate={"semantic_query": "q", "cache": "bypass", "context_fingerprint": "x"},
    )
    assert make_exact_key(other, "t1", "pv") == plain


def test_make_exact_key_uses_the_cache_scope_the_tenant_and_the_policy() -> None:
    plain = make_exact_key(_req(), "t1", "pv")
    assert make_exact_key(_req(fluxgate={"cache_scope": "demo"}), "t1", "pv") != plain
    assert make_exact_key(_req(), "t2", "pv") != plain
    assert make_exact_key(_req(), "t1", "pw") != plain
    assert make_exact_key(_req([SYSTEM, Q2]), "t1", "pv") != plain
    assert cache_scope_of(_req()) == ""
    assert cache_scope_of(_req(fluxgate={"cache": "auto"})) == ""
    assert cache_scope_of(_req(fluxgate={"cache_scope": "demo"})) == "demo"


def test_make_exact_key_refuses_a_request_that_cannot_be_canonicalized() -> None:
    with pytest.raises(ValueError, match="non-finite"):
        make_exact_key(_req(presence_penalty=float("nan")), "t1", "pv")


# ---------------------------------------------------------------- compat hash

VARIATIONS: dict[str, dict[str, Any]] = {
    "model": {"model": "other"},
    "system prompt": {"messages": [{"role": "system", "content": "t"}, Q1]},
    "system role": {"messages": [{"role": "developer", "content": "s"}, Q1]},
    "earlier message": {"messages": [SYSTEM, {"role": "assistant", "content": "a"}, Q1]},
    "tools": {"tools": [{"type": "function", "function": {"name": "f"}}]},
    "tool_choice": {"tool_choice": "none"},
    "response_format": {"response_format": {"type": "json_object"}},
    "temperature": {"temperature": 0.5},
    "top_p": {"top_p": 0.9},
    "seed": {"seed": 3},
    "stop": {"stop": ["END"]},
    "n": {"n": 2},
    "presence_penalty": {"presence_penalty": 0.5},
    "logit_bias": {"logit_bias": {"50256": -100}},
    "unknown parameter": {"x_custom": True},
}


@pytest.mark.parametrize("name", sorted(VARIATIONS))
def test_every_part_of_the_context_changes_the_compat_hash(name: str) -> None:
    fields = dict(VARIATIONS[name])
    messages = fields.pop("messages", None)
    assert _c(messages, **fields) != _c()


def test_a_different_final_question_has_the_same_compat_hash() -> None:
    assert _c([SYSTEM, Q2]) == _c()  # that is what makes a semantic hit possible


def test_max_tokens_and_stream_do_not_change_the_compat_hash() -> None:
    assert _c(max_tokens=10) == _c(max_tokens=500) == _c()
    assert _c(max_completion_tokens=10) == _c()
    assert _c(stream=True, user="u1") == _c()


def test_tenant_policy_and_scope_change_the_compat_hash() -> None:
    base = compat_hash(_req(), "t1", "pv")
    assert compat_hash(_req(), "t2", "pv") != base
    assert compat_hash(_req(), "t1", "pw") != base
    assert compat_hash(_req(), "t1", "pv", cache_scope="demo") != base


def test_a_request_that_does_not_end_with_a_user_message_keeps_every_message() -> None:
    def ending_with(tool_call_id: str) -> list[dict[str, Any]]:
        return [SYSTEM, Q1, {"role": "tool", "content": "x", "tool_call_id": tool_call_id}]

    assert _c(ending_with("a")) != _c(ending_with("b"))


def test_a_context_fingerprint_replaces_the_messages_as_the_context() -> None:
    def with_fp(messages: list[dict[str, Any]], fingerprint: str | None) -> str:
        return compat_hash(_req(messages), "t1", "pv", context_fingerprint=fingerprint)

    other_context = [SYSTEM, {"role": "assistant", "content": "a"}, Q1]
    assert with_fp(BASE, "fp1") == with_fp(other_context, "fp1")
    assert with_fp(BASE, "fp1") != with_fp(BASE, "fp2")
    assert with_fp(BASE, "fp1") != with_fp(BASE, None)
    assert with_fp(BASE, "") == with_fp(BASE, None)  # an empty fingerprint is no fingerprint


def test_the_system_prompt_still_counts_when_a_fingerprint_is_given() -> None:
    a = compat_hash(_req(BASE), "t1", "pv", context_fingerprint="fp")
    b = compat_hash(
        _req([{"role": "system", "content": "t"}, Q1]),
        "t1",
        "pv",
        context_fingerprint="fp",
    )
    assert a != b


def test_compat_hash_is_a_stable_sha256_hex_and_differs_from_the_exact_key() -> None:
    value = _c()
    assert value == _c()
    assert len(value) == 64
    assert value != make_exact_key(_req(), "t1", "pv")


# ------------------------------------------------------------ semantic query


def test_the_sanitized_semantic_query_is_preferred() -> None:
    assert semantic_query_text(_req(), "from the client") == "from the client"


def test_the_final_user_message_is_the_fallback() -> None:
    assert semantic_query_text(_req()) == "q1"
    assert semantic_query_text(_req(), "") == "q1"
    assert semantic_query_text(_req(), None) == "q1"


def test_plain_text_parts_are_joined() -> None:
    parts = [{"type": "text", "text": "h"}, {"type": "text", "text": "i"}]
    assert semantic_query_text(_req([{"role": "user", "content": parts}])) == "hi"


def test_there_is_no_query_when_the_last_message_is_not_user_text() -> None:
    assert semantic_query_text(_req([Q1, {"role": "assistant", "content": "a"}])) is None
    image = [{"type": "image_url", "image_url": {"url": "u"}}]
    assert semantic_query_text(_req([{"role": "user", "content": image}])) is None
    assert semantic_query_text(_req([{"role": "user", "content": "  \n"}])) is None
    assert semantic_query_text(_req(), "   ") is None  # blank override: L2 is bypassed


def test_a_long_query_is_cut() -> None:
    long = "x" * (MAX_SEMANTIC_QUERY_CHARS + 500)
    assert semantic_query_text(_req(), long) == "x" * MAX_SEMANTIC_QUERY_CHARS
    assert (
        semantic_query_text(_req([{"role": "user", "content": long}]))
        == "x" * MAX_SEMANTIC_QUERY_CHARS
    )
