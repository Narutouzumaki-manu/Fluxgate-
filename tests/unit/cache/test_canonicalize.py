"""Tests for the canonical request form (M1-9 step 1)."""

from __future__ import annotations

import copy
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from cache.canonicalize import canonical_form, canonical_request_bytes, plain_text
from shared.contracts.openai_models import ChatCompletionRequest, ChatMessage

USER = {"role": "user", "content": "hi"}


def _req(messages: list[dict[str, Any]] | None = None, **fields: Any) -> ChatCompletionRequest:
    base = {"model": "m", "messages": messages if messages is not None else [USER]}
    return ChatCompletionRequest.model_validate({**base, **fields})


def _bytes(messages: list[dict[str, Any]] | None = None, **fields: Any) -> bytes:
    return canonical_request_bytes(_req(messages, **fields))


def test_the_bytes_are_compact_json_with_sorted_keys() -> None:
    assert _bytes() == b'{"messages":[{"content":"hi","role":"user"}],"model":"m"}'


def test_the_same_request_gives_the_same_bytes() -> None:
    assert _bytes(temperature=0.2, seed=7) == _bytes(temperature=0.2, seed=7)


def test_the_callers_request_is_not_modified() -> None:
    request = _req(temperature=0.2, stop=["b", "a"], tools=[{"type": "function"}])
    before = request.model_copy(deep=True)
    canonical_request_bytes(request)
    assert request == before


EXTRA_KEYS = st.sampled_from(["x_a", "x_b", "x_c", "x_d"])
EXTRA_VALUES = st.integers(-5, 5) | st.text(max_size=5)


@given(st.dictionaries(EXTRA_KEYS, EXTRA_VALUES, min_size=2))
def test_key_order_never_changes_the_bytes(extras: dict[str, Any]) -> None:
    reversed_extras = dict(reversed(list(extras.items())))
    tools = [{"type": "function", "function": {"name": "f", "parameters": extras}}]
    reversed_tools = [
        {"function": {"parameters": reversed_extras, "name": "f"}, "type": "function"}
    ]
    assert _bytes(**extras, tools=tools) == _bytes(**reversed_extras, tools=reversed_tools)


def test_stream_options_user_and_the_fluxgate_field_are_ignored() -> None:
    plain = _bytes()
    extra = _bytes(
        stream=True,
        stream_options={"include_usage": True},
        user="u-1",
        fluxgate={"cache_scope": "demo", "semantic_query": "q", "cache": "bypass"},
    )
    assert plain == extra


VARIATIONS: dict[str, dict[str, Any]] = {
    "model": {"model": "other"},
    "temperature": {"temperature": 0.5},
    "top_p": {"top_p": 0.9},
    "max_tokens": {"max_tokens": 50},
    "stop": {"stop": ["END"]},
    "seed": {"seed": 3},
    "n": {"n": 2},
    "tools": {"tools": [{"type": "function", "function": {"name": "f"}}]},
    "tool_choice": {"tool_choice": "none"},
    "response_format": {"response_format": {"type": "json_object"}},
    "presence_penalty": {"presence_penalty": 0.5},
    "logit_bias": {"logit_bias": {"50256": -100}},
    "unknown parameter": {"x_custom": True},
    "system prompt": {"messages": [{"role": "system", "content": "Be brief."}, USER]},
    "message text": {"messages": [{"role": "user", "content": "hello"}]},
    "message order": {
        "messages": [{"role": "user", "content": "b"}, {"role": "user", "content": "a"}]
    },
    "extra message": {"messages": [USER, {"role": "assistant", "content": "ok"}]},
    "message name": {"messages": [{"role": "user", "content": "hi", "name": "bob"}]},
    "message extra field": {"messages": [{"role": "user", "content": "hi", "x_flag": 1}]},
    "developer role": {"messages": [{"role": "developer", "content": "hi"}]},
}


@pytest.mark.parametrize("name", sorted(VARIATIONS))
def test_every_field_that_can_change_the_answer_changes_the_bytes(name: str) -> None:
    assert _bytes(**VARIATIONS[name]) != _bytes()


def test_message_order_matters() -> None:
    a = [{"role": "user", "content": "a"}, {"role": "user", "content": "b"}]
    assert _bytes(a) != _bytes(list(reversed(a)))


def test_an_omitted_default_differs_from_an_explicit_one() -> None:
    assert _bytes(temperature=1) != _bytes()
    assert _bytes(temperature=1) != _bytes(temperature=0.7)


def test_an_explicit_null_is_the_same_as_an_omitted_value() -> None:
    assert _bytes(temperature=None, x_custom=None) == _bytes()


def test_trailing_whitespace_is_ignored_but_leading_and_inner_whitespace_are_not() -> None:
    assert _bytes([{"role": "user", "content": "hi \n"}]) == _bytes()
    assert _bytes([{"role": "user", "content": " hi"}]) != _bytes()
    assert _bytes([{"role": "user", "content": "h i"}]) != _bytes()


def test_plain_text_parts_are_joined_and_equal_to_a_plain_string() -> None:
    parts = [{"type": "text", "text": "h"}, {"type": "text", "text": "i"}]
    assert _bytes([{"role": "user", "content": parts}]) == _bytes()


def test_parts_that_are_not_plain_text_keep_their_structure() -> None:
    image = [
        {"type": "text", "text": "hi"},
        {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}},
    ]
    other_key = [{"type": "text", "text": "hi", "cache_control": {"type": "ephemeral"}}]
    bad_text = [{"type": "text", "text": 5}]
    seen = {_bytes([{"role": "user", "content": c}]) for c in (image, other_key, bad_text)}
    assert len(seen) == 3
    assert _bytes() not in seen
    assert _bytes([{"role": "user", "content": []}]) != _bytes([{"role": "user", "content": ""}])


def test_missing_content_is_the_same_as_null_content() -> None:
    call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}
    with_null = {"role": "assistant", "content": None, "tool_calls": [call]}
    without = {"role": "assistant", "tool_calls": [call]}
    assert _bytes([with_null]) == _bytes([without])


def test_tool_calls_and_tool_call_ids_are_kept() -> None:
    call = {"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}
    base = _bytes([{"role": "assistant", "tool_calls": [call]}])
    other = {**call, "function": {"name": "g", "arguments": "{}"}}
    assert base != _bytes([{"role": "assistant", "tool_calls": [other]}])
    assert _bytes([{"role": "tool", "content": "x", "tool_call_id": "a"}]) != _bytes(
        [{"role": "tool", "content": "x", "tool_call_id": "b"}]
    )


def test_one_token_limit_has_one_spelling() -> None:
    assert _bytes(max_tokens=100) == _bytes(max_completion_tokens=100)
    assert _bytes(max_tokens=100, max_completion_tokens=100) == _bytes(max_tokens=100)
    assert canonical_form(_req(max_completion_tokens=100))["max_tokens"] == 100


def test_two_different_token_limits_are_both_kept() -> None:
    form = canonical_form(_req(max_tokens=100, max_completion_tokens=200))
    assert form["max_tokens"] == 100
    assert form["max_completion_tokens"] == 200
    assert _bytes(max_tokens=100, max_completion_tokens=200) != _bytes(max_tokens=100)


def test_stop_as_a_string_equals_a_one_item_list_and_its_order_is_ignored() -> None:
    assert _bytes(stop="END") == _bytes(stop=["END"])
    assert _bytes(stop=["b", "a"]) == _bytes(stop=["a", "b"])
    assert _bytes(stop=["a"]) != _bytes(stop=["a", "b"])


def test_whole_number_floats_equal_ints_and_other_floats_do_not() -> None:
    assert _bytes(presence_penalty=0) == _bytes(presence_penalty=0.0)
    assert _bytes(presence_penalty=0.5) != _bytes(presence_penalty=0)
    assert _bytes(x_big=1e300)  # too large for an int: stays a float and still serializes


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_numbers_are_rejected(bad: float) -> None:
    with pytest.raises(ValueError, match="non-finite"):
        _bytes(presence_penalty=bad)


def test_a_non_string_dictionary_key_is_rejected() -> None:
    with pytest.raises(ValueError, match="non-string"):
        _bytes(x_odd={1: "a"})


def test_too_deep_nesting_is_rejected() -> None:
    deep: Any = "x"
    for _ in range(100):
        deep = [deep]
    with pytest.raises(ValueError, match="too deeply"):
        _bytes(x_deep=deep)


def test_an_integer_beyond_64_bits_is_rejected_cleanly() -> None:
    with pytest.raises(ValueError, match="canonically"):
        _bytes(x_huge=10**30)


def test_the_form_is_a_plain_copy_that_can_be_changed_without_side_effects() -> None:
    request = _req(tools=[{"type": "function"}])
    form = canonical_form(request)
    form["tools"].append("changed")
    assert canonical_form(request)["tools"] == [{"type": "function"}]
    assert copy.deepcopy(canonical_form(request)) == canonical_form(request)


def test_plain_text_returns_text_only_for_plain_content() -> None:
    def message(content: Any) -> ChatMessage:
        return ChatMessage.model_validate({"role": "user", "content": content})

    assert plain_text(message("hi \n")) == "hi"
    assert (
        plain_text(message([{"type": "text", "text": "h"}, {"type": "text", "text": "i"}])) == "hi"
    )
    assert plain_text(message([{"type": "image_url", "image_url": {"url": "u"}}])) is None
    assert plain_text(message([])) is None
    assert plain_text(ChatMessage(role="assistant", content=None)) is None


def test_a_null_extra_message_field_is_the_same_as_an_omitted_one() -> None:
    assert _bytes([{"role": "user", "content": "hi", "x_flag": None}]) == _bytes()
