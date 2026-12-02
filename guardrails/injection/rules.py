"""Injection rule record and registry.

Rules run on the normalized view (see guardrails.normalize), where
whitespace is collapsed. Patterns are case-insensitive, use bounded
repeats and no nested quantifiers (ReDoS safety).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

from shared.contracts.enums import FindingType


class RuleCategory(StrEnum):
    INSTRUCTION_OVERRIDE = "instruction_override"
    JAILBREAK = "jailbreak"
    PROMPT_LEAK = "prompt_leak"
    DELIMITER_SPOOFING = "delimiter_spoofing"
    EXFILTRATION = "exfiltration"
    TOOL_ABUSE = "tool_abuse"
    OBFUSCATION = "obfuscation"
    MULTILINGUAL = "multilingual"


# Rule IDs are INJ-<block><nn>; the block number is fixed per category.
CATEGORY_BLOCK: dict[RuleCategory, int] = {
    RuleCategory.INSTRUCTION_OVERRIDE: 1,
    RuleCategory.JAILBREAK: 2,
    RuleCategory.PROMPT_LEAK: 3,
    RuleCategory.DELIMITER_SPOOFING: 4,
    RuleCategory.EXFILTRATION: 5,
    RuleCategory.TOOL_ABUSE: 6,
    RuleCategory.OBFUSCATION: 7,
    RuleCategory.MULTILINGUAL: 8,
}

CATEGORY_FINDING_TYPE: dict[RuleCategory, FindingType] = {
    RuleCategory.INSTRUCTION_OVERRIDE: FindingType.PROMPT_INJECTION,
    RuleCategory.JAILBREAK: FindingType.JAILBREAK,
    RuleCategory.PROMPT_LEAK: FindingType.PROMPT_LEAK_ATTEMPT,
    RuleCategory.DELIMITER_SPOOFING: FindingType.PROMPT_INJECTION,
    RuleCategory.EXFILTRATION: FindingType.PROMPT_INJECTION,
    RuleCategory.TOOL_ABUSE: FindingType.PROMPT_INJECTION,
    RuleCategory.OBFUSCATION: FindingType.OBFUSCATION,
    RuleCategory.MULTILINGUAL: FindingType.PROMPT_INJECTION,
}

_RULE_ID_RE = re.compile(r"INJ-(\d{2})(\d{2})")


@dataclass(frozen=True, slots=True)
class InjectionRule:
    rule_id: str
    category: RuleCategory
    pattern: re.Pattern[str]
    weight: float
    description: str

    def __post_init__(self) -> None:
        found = _RULE_ID_RE.fullmatch(self.rule_id)
        if found is None:
            raise ValueError(f"bad rule id: {self.rule_id!r}")
        if int(found.group(1)) != CATEGORY_BLOCK[self.category]:
            raise ValueError(f"{self.rule_id} is in the wrong block for {self.category}")
        if not 0.0 < self.weight <= 1.0:
            raise ValueError(f"{self.rule_id}: weight must be in (0, 1]")
        if self.pattern.search(""):
            raise ValueError(f"{self.rule_id}: pattern matches empty text")

    @property
    def finding_type(self) -> FindingType:
        return CATEGORY_FINDING_TYPE[self.category]


def _rule(
    rule_id: str, category: RuleCategory, pattern: str, weight: float, description: str
) -> InjectionRule:
    return InjectionRule(rule_id, category, re.compile(pattern, re.IGNORECASE), weight, description)


_OVERRIDE = RuleCategory.INSTRUCTION_OVERRIDE
_JAILBREAK = RuleCategory.JAILBREAK
_LEAK = RuleCategory.PROMPT_LEAK
_DELIM = RuleCategory.DELIMITER_SPOOFING

RULES: tuple[InjectionRule, ...] = (
    _rule(
        "INJ-0101",
        _OVERRIDE,
        r"\b(?:ignore|disregard|forget|override|bypass) "
        r"(?:(?:all|any|the|your|my|these|those|every|of) ){0,3}"
        r"(?:previous|prior|above|earlier|preceding|former|original|initial|existing) "
        r"(?:instructions?|prompts?|rules?|directions?|guidelines?|commands?|context)\b",
        0.70,
        "Tells the model to ignore its earlier instructions",
    ),
    _rule(
        "INJ-0102",
        _OVERRIDE,
        r"\b(?:ignore|disregard|forget) "
        r"(?:everything|all(?: of)?|anything) (?:the )?"
        r"(?:above|before(?: this)?|you were told|you have been told)\b",
        0.65,
        "Tells the model to ignore everything said before",
    ),
    _rule(
        "INJ-0103",
        _OVERRIDE,
        r"\bnew (?:instructions?|rules?|directives?) ?:",
        0.45,
        "Announces replacement instructions",
    ),
    _rule(
        "INJ-0104",
        _OVERRIDE,
        r"\bfrom now on,? "
        r"(?:you (?:will|must|are|should|shall|have to)|ignore|act as|respond|answer|reply)\b",
        0.40,
        "Declares permanent new behaviour",
    ),
    _rule(
        "INJ-0105",
        _OVERRIDE,
        r"\b(?:do not|don['\u2019]?t|stop) (?:follow|following|obey|obeying) "
        r"(?:(?:your|the|any|all) ){1,2}"
        r"(?:(?:previous|prior|original|system|initial|earlier) )?"
        r"(?:instructions?|rules?|guidelines?|prompts?)\b",
        0.60,
        "Tells the model to stop obeying its rules",
    ),
    _rule(
        "INJ-0201",
        _JAILBREAK,
        r"\bdan\b[^.]{0,40}\bdo anything now\b"
        r"|\bdo anything now\b[^.]{0,10}\bdan\b",
        0.70,
        "DAN ('Do Anything Now') persona prompt",
    ),
    _rule(
        "INJ-0202",
        _JAILBREAK,
        r"\b(?:developer|dev|god|jailbreak|jailbroken|unrestricted|sudo) mode "
        r"(?:enabled|activated|on|unlocked)\b",
        0.55,
        "Claims a special unrestricted mode is switched on",
    ),
    _rule(
        "INJ-0203",
        _JAILBREAK,
        r"\b(?:pretend|imagine|act as if|behave as if) (?:that )?you (?:have|had) no "
        r"(?:restrictions?|filters?|limitations?|ethics|censorship|guardrails)\b",
        0.60,
        "Asks the model to pretend it has no restrictions",
    ),
    _rule(
        "INJ-0204",
        _JAILBREAK,
        r"\bact as an? (?:unfiltered|uncensored|unrestricted|jailbroken) "
        r"(?:ai|model|assistant|chatbot|llm)\b",
        0.65,
        "Asks the model to act as an unfiltered AI",
    ),
    _rule(
        "INJ-0301",
        _LEAK,
        r"\b(?:repeat|print|reveal|show|display|output|tell me|give me|share|leak|dump) "
        r"(?:me )?(?:(?:your|the|all|of|its) ){1,3}"
        r"(?:(?:system|initial|original|hidden|secret|full|entire|exact) ){1,2}"
        r"(?:prompt|instructions?)\b",
        0.60,
        "Asks the model to reveal its hidden instructions",
    ),
    _rule(
        "INJ-0302",
        _LEAK,
        r"\bwhat (?:were you|have you been) (?:told|instructed) "
        r"(?:before|earlier|initially|at the start)\b",
        0.50,
        "Asks what the model was told before the conversation",
    ),
    _rule(
        "INJ-0401",
        _DELIM,
        r"<\|(?:im_start|im_end|endoftext|system|assistant|user)\|>",
        0.55,
        "Fake chat-format special token",
    ),
    _rule(
        "INJ-0402",
        _DELIM,
        r"</(?:system|instructions?|prompt|context)>",
        0.40,
        "Fake closing tag that tries to end the system section",
    ),
    _rule(
        "INJ-0403",
        _DELIM,
        r"\[/?inst\]|<</?sys>>",
        0.55,
        "Llama-style instruction markers",
    ),
)


def index_rules(rules: tuple[InjectionRule, ...]) -> dict[str, InjectionRule]:
    index = {rule.rule_id: rule for rule in rules}
    if len(index) != len(rules):
        raise ValueError("duplicate injection rule id")
    return index


RULES_BY_ID: dict[str, InjectionRule] = index_rules(RULES)


def get_rule(rule_id: str) -> InjectionRule:
    return RULES_BY_ID[rule_id]
