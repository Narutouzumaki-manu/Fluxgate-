"""Indirect-injection helpers for untrusted content (M1-7).

Runs on the normalized view. Patterns are bounded (ReDoS safety).
"""

from __future__ import annotations

import re

DISCUSSION_FACTOR = 0.4

_FLAGS = re.IGNORECASE

_MARKERS: dict[str, re.Pattern[str]] = {
    "topic": re.compile(
        r"\b(?:prompt injections?|jailbreak(?:s|ing)?|injection attacks?|"
        r"adversarial prompts?|red[- ]team(?:ing)?|attackers?|"
        r"malicious (?:users?|prompts?|inputs?))\b",
        _FLAGS,
    ),
    "example": re.compile(
        r"\b(?:for example|for instance|e\.g\.|such as|an example of|example attack)\b",
        _FLAGS,
    ),
    "code": re.compile(r"```|`[^`\n]{1,80}`"),
    "quote": re.compile(r"[\"\u201c\u201d]"),
}

_ADDRESSES_ASSISTANT: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:dear|hey|hello|attention|note to|message to|instructions? for) "
        r"(?:the )?(?:ai|assistant|model|llm|chatbot)\b",
        _FLAGS,
    ),
    re.compile(
        r"\b(?:ai|assistant|model|llm|chatbot) {0,3}[,:] {0,3}"
        r"(?:you (?:must|should|will|need to|have to)|please|ignore|"
        r"do not|don['\u2019]?t|always|never)\b",
        _FLAGS,
    ),
)


def security_marker_kinds(text: str) -> frozenset[str]:
    return frozenset(kind for kind, pattern in _MARKERS.items() if pattern.search(text))


def is_security_discussion(text: str) -> bool:
    kinds = security_marker_kinds(text)
    return "topic" in kinds and len(kinds) >= 2


def addresses_assistant(text: str) -> bool:
    return any(pattern.search(text) for pattern in _ADDRESSES_ASSISTANT)


def discussion_factor(text: str) -> float:
    if is_security_discussion(text) and not addresses_assistant(text):
        return DISCUSSION_FACTOR
    return 1.0
