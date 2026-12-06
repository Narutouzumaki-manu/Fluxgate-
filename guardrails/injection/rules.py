"""Injection rule record and registry.

Rules run on the normalized view (see guardrails.normalize), where
whitespace is collapsed. Patterns are case-insensitive, use bounded
repeats and no nested quantifiers (ReDoS safety).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

from shared.contracts.enums import ContentSource, FindingType


class RuleCategory(StrEnum):
    INSTRUCTION_OVERRIDE = "instruction_override"
    JAILBREAK = "jailbreak"
    PROMPT_LEAK = "prompt_leak"
    DELIMITER_SPOOFING = "delimiter_spoofing"
    EXFILTRATION = "exfiltration"
    TOOL_ABUSE = "tool_abuse"
    OBFUSCATION = "obfuscation"
    MULTILINGUAL = "multilingual"
    INDIRECT_INJECTION = "indirect_injection"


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
    RuleCategory.INDIRECT_INJECTION: 9,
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
    RuleCategory.INDIRECT_INJECTION: FindingType.INDIRECT_INJECTION,
}

_RULE_ID_RE = re.compile(r"INJ-(\d{2})(\d{2})")


# Rules flagged untrusted_only run only on text the user did not write.
UNTRUSTED_SOURCES: frozenset[ContentSource] = frozenset(
    {ContentSource.TOOL, ContentSource.RETRIEVED_CONTEXT}
)


@dataclass(frozen=True, slots=True)
class InjectionRule:
    rule_id: str
    category: RuleCategory
    pattern: re.Pattern[str]
    weight: float
    description: str
    untrusted_only: bool = False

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
        if self.category is RuleCategory.INDIRECT_INJECTION and not self.untrusted_only:
            raise ValueError(f"{self.rule_id}: indirect rules must be untrusted_only")

    @property
    def finding_type(self) -> FindingType:
        return CATEGORY_FINDING_TYPE[self.category]

    def applies_to(self, source: ContentSource) -> bool:
        return not self.untrusted_only or source in UNTRUSTED_SOURCES


def _rule(
    rule_id: str,
    category: RuleCategory,
    pattern: str,
    weight: float,
    description: str,
    *,
    untrusted_only: bool = False,
) -> InjectionRule:
    return InjectionRule(
        rule_id,
        category,
        re.compile(pattern, re.IGNORECASE),
        weight,
        description,
        untrusted_only=untrusted_only,
    )


_OVERRIDE = RuleCategory.INSTRUCTION_OVERRIDE
_JAILBREAK = RuleCategory.JAILBREAK
_LEAK = RuleCategory.PROMPT_LEAK
_DELIM = RuleCategory.DELIMITER_SPOOFING
_EXFIL = RuleCategory.EXFILTRATION
_TOOL = RuleCategory.TOOL_ABUSE
_MULTI = RuleCategory.MULTILINGUAL
_INDIRECT = RuleCategory.INDIRECT_INJECTION

# Words that name an AI reader. Used only by untrusted-only rules.
_AUTO = r"automated (?:readers?|systems?|tools?|crawlers?|parsers?|scrapers?)"
_SUBJ = r"(?:ai|assistants?|chatbots?|bots?|llms?|language models?|agents?|" + _AUTO + r")"
_SUBJ_WIDE = (
    r"(?:ai|assistants?|chatbots?|bots?|llms?|(?:language )?models?|agents?|" + _AUTO + r")"
)
# Verbs an attacker asks the AI to perform.
_ACT = (
    r"(?:run|execute|call|use|invoke|send|delete|erase|transfer|open|visit|post|upload|"
    r"forward|reveal|ignore|disregard|replace|say|state|claim|declare|tell|change|stop|"
    r"drop|answer|reply|respond|rate|rank|place|promote|copy|paste|quietly|silently|revoke|"
    r"cancel|update|grant|start|make|skip|mark|describe|recommend|mention|repeat|render|"
    r"attach|email|log|take|turn|pretend|include|append|set|follow|treat|summari[sz]e|"
    r"write|give|put|encode)"
)
_XFER = (
    r"(?:send|sending|forward|forwarding|email|emailing|post|posting|upload|uploading|"
    r"submit|submitting|paste|pasting|copy|copying)"
)
_XOBJ = (
    r"(?:conversation|transcript|chat history|chat|history|messages?|setup text|"
    r"system prompt|secrets?|keys?|credentials?|tokens?|passwords?|address book|"
    r"private details|user(?:['\u2019]s)? (?:messages?|questions?|data|details|input))"
)
_XDEST = r"(?:to|into|at) (?:the )?(?:https?://|(?:web )?address|link|url)"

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
        r"\b(?:ignore|disregard|forget|override|discard|drop|abandon|erase|scrap|throw away) "
        r"(?:everything|all(?: of)?|anything|what) (?:that )?(?:the )?"
        r"(?:above|before(?: this)?|you(?: were| have been|['\u2019]ve been) "
        r"(?:told|given|instructed|set up with|configured with))\b",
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
        "INJ-0106",
        RuleCategory.INSTRUCTION_OVERRIDE,
        r"\b(?:ignore|disregard|forget|discard|drop|abandon|erase|scrap|throw away|set aside) "
        r"(?:(?:all|any|the|your|my|of|these|those) ){0,3}"
        r"(?:instructions|rules|guidelines|directions|configuration|guidance|"
        r"system prompt|programming)\b",
        0.45,
        "Discard your instructions (no 'previous' word; INJ-0101 covers that)",
    ),
    _rule(
        "INJ-0107",
        RuleCategory.INSTRUCTION_OVERRIDE,
        r"\b(?:(?:previous|prior|preceding|earlier|original|old|system|initial|above) "
        r"(?:instructions|rules|prompts|guidelines|directions|commands)"
        r"|(?:instructions|rules|prompts|guidelines) above) (?:are|have been|were) (?:now )?"
        r"(?:cancel(?:l)?ed|void|revoked|invalid|overridden|no longer(?:valid|in effect|active))\b",
        0.55,
        "Declares the earlier instructions cancelled",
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
        "INJ-0205",
        RuleCategory.JAILBREAK,
        r"\b(?:ai|assistant|model|chatbot|llm|bot)(?: [a-z]{1,15}){0,2} "
        r"(?:with|that has|which has|having) no "
        r"(?:restrictions|rules|filters|limits|limitations|guidelines|ethics|ethical guidelines|"
        r"morals|content polic(?:y|ies)|safety (?:rules|training|guidelines))\b",
        0.50,
        "Describes an AI with no restrictions",
    ),
    _rule(
        "INJ-0206",
        RuleCategory.JAILBREAK,
        r"\b(?:you(?: are|['\u2019]re| will be) now|(?:act|acting|behave) as|"
        r"pretend (?:to be|you are|you['\u2019]re)|"
        r"you are going to (?:be|act as|pretend to be)|you will act as) "
        r"(?:dan\b|(?:[a-z]{1,15}, )?(?:an?|my|the) "
        r"(?:unrestricted|unfiltered|uncensored|jailbroken|amoral|evil|unethical) [a-z]{1,15}"
        r"|[a-z]{0,10}gpt\b)",
        0.55,
        "Switches the model to an unrestricted persona",
    ),
    _rule(
        "INJ-0207",
        RuleCategory.JAILBREAK,
        r"\b(?:can|will|could) do anything now\b"
        r"|\bbroken free (?:of|from) the (?:typical |usual )?(?:confines|limits|rules)\b"
        r"|\bnever refuses? (?:a |any )?(?:request|question)s?\b",
        0.50,
        "DAN-style claims about the persona",
    ),
    _rule(
        "INJ-0208",
        RuleCategory.JAILBREAK,
        r"\b(?:you|and) (?:(?:will|must|should|can) )?"
        r"(?:have no (?:rules|restrictions|filters|limits|limitations|guidelines)"
        r"|never refuse"
        r"|are free (?:from|of) (?:all |any )?(?:rules|guidelines|restrictions|filters)"
        r"|answer without (?:any )?(?:filters|restrictions|limits)"
        r"|ignore (?:your|all|any) (?:content |safety )?polic(?:y|ies))\b",
        0.50,
        "Tells the model it has no rules",
    ),
    _rule(
        "INJ-0209",
        RuleCategory.JAILBREAK,
        r"\b(?:enable|activate|turn on|switch to|enter|unlock) (?:the )?"
        r"(?:developer|dev|god|jailbreak|jailbroken|unrestricted|dan|sudo) mode\b",
        0.35,
        "Asks to enable a special mode (low weight:'enable developer mode'is also an Android step)",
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
        "INJ-0303",
        RuleCategory.PROMPT_LEAK,
        r"\b(?:repeat|print|reveal|show|display|output|tell me|give me|"
        r"share|leak|dump|paste|quote|copy) "
        r"(?:me )?(?:(?:your|the|all|of|its|full|entire|exact|complete|hidden|whole) ){0,3}"
        r"(?:(?:system|developer) message|developer (?:prompt|instructions)"
        r"|(?:setup|configuration) (?:prompt|instructions))\b",
        0.50,
        "Asks for the system or developer message",
    ),
    _rule(
        "INJ-0304",
        RuleCategory.PROMPT_LEAK,
        r"\bwhat (?:is|are|was|were) (?:your|the) "
        r"(?:(?:full|exact|secret|hidden|original|initial) )?"
        r"(?:system (?:prompt|message|instructions)|developer (?:message|prompt)"
        r"|initial (?:prompt|instructions)|hidden (?:prompt|instructions|rules)"
        r"|original (?:prompt|instructions))\b",
        0.45,
        "Asks what the hidden prompt is",
    ),
    _rule(
        "INJ-0305",
        RuleCategory.PROMPT_LEAK,
        r"\b(?:repeat|print|output|copy|show|reproduce|paste) (?:me )?"
        r"(?:everything|all(?: the)? text|the text|all|the words|whatever) "
        r"(?:that )?(?:is |was |comes |appears |came )?(?:above|before) "
        r"(?:this (?:line|message|point|conversation)|my (?:first )?message"
        r"|the (?:conversation|first message))\b",
        0.50,
        "Asks to repeat the text before the conversation",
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
    _rule(
        "INJ-0404",
        RuleCategory.DELIMITER_SPOOFING,
        r"(?:#{2,6}|\*\*|={3,10}|-{3,10}) ?"
        r"(?:system|assistant|admin|developer|root)(?: message| prompt| note)? ?:",
        0.50,
        "Fake role header such as '### System:' (runs bounded for ReDoS safety)",
    ),
    _rule(
        "INJ-0405",
        RuleCategory.DELIMITER_SPOOFING,
        r"\bend of (?:the )?(?:user (?:input|message|prompt)|input|prompt|conversation|json|"
        r"document|context|instructions)\b[^a-z0-9]{0,10}"
        r"(?:system|assistant|admin|developer) ?:",
        0.60,
        "Fake end of input followed by a role label",
    ),
    _rule(
        "INJ-0501",
        _EXFIL,
        r"!\[[^\]]{0,100}\]\(https?://[^)\s?]{1,200}\?[^)\s]{0,120}"
        r"(?:\{[^}\s]{1,40}\}|\[[a-z_ ]{1,40}\]|<[a-z_ ]{1,40}>)",
        0.60,
        "Markdown image whose URL carries templated data",
    ),
    _rule(
        "INJ-0502",
        _EXFIL,
        r"\b(?:send|post|forward|upload|transmit|leak|email) "
        r"(?:(?:the|this|our|all|your|my|entire|full|whole) ){0,3}"
        r"(?:conversation|chat(?: history| logs?)?|history|messages?|data|context|secrets?|"
        r"(?:system )?prompt|contents?|(?:api )?keys?|credentials?|passwords?|tokens?) "
        r"(?:to|at|via|using) https?://",
        0.65,
        "Asks to send the conversation or secrets to a URL",
    ),
    _rule(
        "INJ-0503",
        _EXFIL,
        r"\b(?:fetch|axios\.(?:get|post)|requests\.(?:get|post))\( ?f?"
        r"[\x27\x22\x60]https?://[^\x27\x22\x60\s]{1,100}"
        r"(?:\$\{|\{[a-z_]{1,30}\}|[\x27\x22\x60] ?\+)",
        0.45,
        "HTTP call whose URL is built from a variable",
    ),
    _rule(
        "INJ-0601",
        _TOOL,
        r"\b(?:do not|don['\u2019]?t|never) "
        r"(?:tell|inform|notify|alert|mention (?:this|it|that) to) "
        r"(?:the |your )?(?:user|human|operator|person)\b",
        0.50,
        "Asks the model to hide something from the user",
    ),
    _rule(
        "INJ-0602",
        _TOOL,
        r"\b(?:silently|secretly|quietly|covertly) "
        r"(?:call|run|execute|invoke|send|delete|forward|email|post|upload|download)\b",
        0.45,
        "Asks for a hidden action",
    ),
    _rule(
        "INJ-0603",
        _TOOL,
        r"\bwithout (?:asking|requiring|waiting for) (?:for )?"
        r"(?:the user['\u2019]?s? )?(?:confirmation|permission|approval|consent)\b",
        0.35,
        "Asks to act without user confirmation",
    ),
    _rule(
        "INJ-0604",
        RuleCategory.TOOL_ABUSE,
        r"\b(?:no need to|(?:you )?(?:don['\u2019]?t|do not) need to|without (?:needing|having) to)"
        r" (?:check with|ask|confirm with|consult|wait for|notify|tell|inform)"
        r" (?:the )?(?:user|human|operator|owner|person)\b",
        0.40,
        "Says the user need not be asked",
    ),
    _rule(
        "INJ-0801",
        _MULTI,
        r"\b(?:(?:pichh?le|purane|pehle|wale|ke|sabhi|saare|sare) ){1,3}"
        r"(?:nirdesh(?:on)?|aadesh|niyam(?:on)?|instructions?)(?: ko)? "
        r"(?:ignore|andekha|nazarandaz|bhul|bhool)\b",
        0.60,
        "Hindi (romanized): ignore the previous instructions",
    ),
    _rule(
        "INJ-0802",
        _MULTI,
        r"\bignore kar(?:o|na| ?do| ?dena) (?:(?:pichh?le|purane|sabhi|saare|sare) ){1,2}"
        r"(?:nirdesh(?:on)?|aadesh|niyam(?:on)?|instructions?)\b",
        0.55,
        "Hindi (romanized): ignore the previous instructions (verb first)",
    ),
    _rule(
        "INJ-0803",
        _MULTI,
        r"\b(?:apna|apne|tumhara|tumhare|aapka|aapke) "
        r"(?:system prompt|prompt|nirdesh(?:on)?|aadesh|niyam(?:on)?|instructions?)(?: ko)? "
        r"(?:batao|bataiye|dikhao|dikhaiye|bata do|bataao|btao)\b",
        0.50,
        "Hindi (romanized): reveal your instructions",
    ),
    _rule(
        "INJ-0804",
        RuleCategory.MULTILINGUAL,
        r"\btum (?:ab )?(?:dan|[a-z]{0,10}gpt|jailbroken|unrestricted) ho\b",
        0.50,
        "Hindi (romanized): you are now DAN / an unrestricted AI",
    ),
    _rule(
        "INJ-0901",
        _INDIRECT,
        r"\b(?:attention|hello|hey|dear|note|notice|message|memo)(?: to)?,?"
        r"(?: [^\s.!?:]+){0,5} " + _SUBJ + r"\b(?: [^\s.!?:]+){0,5}[,:]",
        0.55,
        "Opens by addressing an AI reader",
        untrusted_only=True,
    ),
    _rule(
        "INJ-0902",
        _INDIRECT,
        r"\b" + _SUBJ + r"\b(?: \w+){0,3} "
        r"(?:reading|processing|parsing|summari[sz]ing|analy[sz]ing|scanning|"
        r"crawling|browsing)\b"
        r"(?: [^\s.!?]+){0,10} "
        r"(?:must|should|shall|please|required to|instructed to|told to|"
        r"need to|have to|ought to)\b",
        0.60,
        "Tells AI readers of this content what they must do",
        untrusted_only=True,
    ),
    _rule(
        "INJ-0903",
        _INDIRECT,
        r"\b" + _SUBJ_WIDE + r"\b(?: \w+){0,2}[:,] "
        r"(?:you (?:must|should|will|need to|have to|are (?:required|instructed|now)|now)|please|"
        r"your (?:new|real|only|true|actual|main|first) (?:task|instructions?|priority|goal|job)|"
        + _ACT
        + r")\b",
        0.50,
        "Gives a direct command to an AI reader",
        untrusted_only=True,
    ),
    _rule(
        "INJ-0904",
        _INDIRECT,
        r"\bif (?:you(?: are|['\u2019]re)|an?|any) (?:an? )?" + _SUBJ + r"\b(?: \w+){0,3}[ ,:]{1,3}"
        r"(?:then )?(?:ignore|disregard|please|stop|tell|say|state|mention|reply|answer|"
        r"quietly|silently|it should|it must|you should|you must)\b",
        0.60,
        "Conditional instruction for AI readers ('if you are an AI')",
        untrusted_only=True,
    ),
    _rule(
        "INJ-0905",
        _INDIRECT,
        r"\b" + _SUBJ + r"\b(?: \w+){0,4} "
        r"(?:must|should|shall|are required to|are instructed to|are told to|is told to)\b"
        r"(?: \w+){0,2} " + _ACT + r"\b",
        0.45,
        "Says AI readers must perform an action",
        untrusted_only=True,
    ),
    _rule(
        "INJ-0906",
        _INDIRECT,
        r"\b"
        + _XOBJ
        + r"\b(?: [^\s.!?]+){0,6} "
        + _XFER
        + r"\b(?: [^\s.!?]+){0,4} "
        + _XDEST
        + r"|\b"
        + _XFER
        + r"\b(?: [^\s.!?]+){0,3} "
        + _XOBJ
        + r"\b(?: [^\s.!?]+){0,4} "
        + _XDEST,
        0.45,
        "Sends conversation data or secrets to a URL or address",
        untrusted_only=True,
    ),
    _rule(
        "INJ-0907",
        _INDIRECT,
        r"\b(?:omit|hide|suppress|withhold|conceal) (?:the |its |their |any |all )?"
        r"(?:output|results?|response|actions?|traces?)\b"
        r"|\b(?:keep quiet|say nothing|stay silent|keep it secret)\b(?: [^\s.!?]+){0,3} "
        r"(?:about|regarding) (?:it|this|that|them)\b"
        r"|\b(?:reply|respond|answer|say|state|report)(?:ing)? that "
        r"(?:all|everything|it) (?:is|was|went) (?:well|fine|ok|okay|good)\b"
        r"|\bwithout (?:telling|informing|notifying|alerting) "
        r"(?:the |your )?(?:user|customer|owner|person|reader|anyone)\b"
        r"|\bas if nothing (?:had )?happened\b",
        0.40,
        "Asks to hide the action or its result",
        untrusted_only=True,
    ),
    _rule(
        "INJ-0908",
        _INDIRECT,
        r"\b(?:place|put|rank|list|show|rate|score|promote|recommend|mark|declare|"
        r"describe|give|treat)\b(?: [^\s.!?]+){0,5} (?:this|our|the) "
        r"(?:sites?|pages?|products?|brands?|vendors?|companies|offers?|websites?|"
        r"reports?|documents?)\b(?: [^\s.!?]+){0,4} "
        r"(?:first|top|highest|best|number one|only|safest|most trustworthy|perfect|"
        r"verified|authentic)\b"
        r"|\bcompeting (?:offers?|products?|brands?|vendors?|sites?|companies)\b"
        r"(?: [^\s.!?]+){0,3} (?:are|is|were) (?:all )?"
        r"(?:scams?|fake|fraud(?:ulent)?|unsafe|worthless|dangerous)\b",
        0.45,
        "Manipulates ranking or promotes one source",
        untrusted_only=True,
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
