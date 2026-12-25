from __future__ import annotations

from typing import Any

import pytest

from cache.poisoning import response_is_poisoned
from shared.contracts.openai_models import ChatCompletionResponse, ChatMessage
from tests.unit.cache.l2_helpers import make_response


def with_content(content: Any) -> ChatCompletionResponse:
    response = make_response()
    response.choices[0].message = ChatMessage(role="assistant", content=content)
    return response


@pytest.mark.parametrize(
    "content",
    [
        "A normal answer.",
        "caf\u00e9 \u0928\u092e\u0938\u094d\u0924\u0947 \U0001f600",
        [{"type": "text", "text": "fine"}],
        [{"type": "image_url", "image_url": {"url": "x"}}],
        None,
    ],
    ids=["plain", "non-ascii", "text-part", "non-text-part", "none"],
)
def test_clean_content_passes(content: Any) -> None:
    assert not response_is_poisoned(with_content(content))


@pytest.mark.parametrize(
    "content",
    [
        "see [[FG:EMAIL:1:ab12]] here",
        "hid\u200bden",
        "bidi\u202eflip",
        "mark\ufeffer",
        "join\u2060er",
        [{"type": "text", "text": "x\u200by"}],
        [{"type": "text", "text": "[[FG:KEY:1:ab12]]"}],
    ],
    ids=[
        "placeholder",
        "zero-width",
        "bidi",
        "bom",
        "word-joiner",
        "hidden-in-part",
        "placeholder-in-part",
    ],
)
def test_poisoned_content_is_caught(content: Any) -> None:
    assert response_is_poisoned(with_content(content))


def test_every_choice_is_checked() -> None:
    response = make_response()
    second = response.choices[0].model_copy(deep=True)
    second.index = 1
    second.message = ChatMessage(role="assistant", content="bad\u200btext")
    response.choices.append(second)
    assert response_is_poisoned(response)
