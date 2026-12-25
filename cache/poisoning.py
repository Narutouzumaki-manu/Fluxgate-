"""Write-time poisoning checks that need no guardrail code (TRD A7.7)."""

from __future__ import annotations

import re
from collections.abc import Iterator

from shared.contracts.openai_models import ChatCompletionResponse

# TRD A5.1 placeholder prefix. The cache cannot import guardrails, so it is repeated here.
PLACEHOLDER_PREFIX = "[[FG:"
_HIDDEN = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")


def _texts(response: ChatCompletionResponse) -> Iterator[str]:
    for choice in response.choices:
        content = choice.message.content
        if isinstance(content, str):
            yield content
        elif isinstance(content, list):
            for part in content:
                text = part.get("text")
                if isinstance(text, str):
                    yield text


def response_is_poisoned(response: ChatCompletionResponse) -> bool:
    """True if a stored copy could carry hidden text or a forged placeholder to later callers."""
    return any(PLACEHOLDER_PREFIX in text or _HIDDEN.search(text) for text in _texts(response))
