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
)


def index_rules(rules: tuple[InjectionRule, ...]) -> dict[str, InjectionRule]:
    index = {rule.rule_id: rule for rule in rules}
    if len(index) != len(rules):
        raise ValueError("duplicate injection rule id")
    return index


RULES_BY_ID: dict[str, InjectionRule] = index_rules(RULES)


def get_rule(rule_id: str) -> InjectionRule:
    return RULES_BY_ID[rule_id]
