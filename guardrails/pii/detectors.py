"""PII detectors (M1-2). Each detector scans text and reports where it found something.

Detectors only FIND; M1-4 hides. Spans refer to the string that was scanned, normally the
normalized view's text. All regexes use bounded repeats (ReDoS rule).
"""

from __future__ import annotations

import re
import string
from collections.abc import Iterator
from dataclasses import replace

from guardrails.detection import Detection as Detection  # re-exported for existing imports
from guardrails.detection import resolve_overlaps as resolve_overlaps  # likewise
from guardrails.pii.validators import card_network, is_valid_aadhaar, is_valid_card, is_valid_pan
from shared.contracts.enums import FindingType

# --- Email ---------------------------------------------------------------------
_EMAIL_DOMAIN_RE = re.compile(r"@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}")
_LOCAL_CHARS = frozenset(string.ascii_letters + string.digits + "._%+-")
_TLD_START_RE = re.compile(r"[A-Za-z]{2}")
_MAX_DOMAIN_CHARS = 255


def detect_email(text: str) -> list[Detection]:
    """Find emails. Addresses glued to each other become one span (hide more, never less)."""
    found: list[Detection] = []
    floor = 0  # end of the previous email
    for m in _EMAIL_DOMAIN_RE.finditer(text):
        labels = m.group()[1:].rstrip("-").split(".")
        # Drop trailing labels that cannot start a TLD, instead of dropping the whole email.
        while len(labels) > 1 and not _TLD_START_RE.match(labels[-1]):
            labels.pop()
        domain = ".".join(labels).rstrip("-")
        if len(labels) < 2 or len(domain) > _MAX_DOMAIN_CHARS:
            continue
        start = m.start()
        while start > floor and text[start - 1] in _LOCAL_CHARS:
            start -= 1
        glued = bool(found) and start == floor
        if start == m.start() and not glued:
            continue  # nothing before the '@'
        floor = m.start() + 1 + len(domain)
        if glued:
            found[-1] = replace(found[-1], end=floor)
        else:
            found.append(Detection(FindingType.PII_EMAIL, "PII-EMAIL-001", start, floor, 0.95))
    return found


# --- Phone ---------------------------------------------------------------------
# Indian mobile: optional +91 / 0091 / 0, then 6-9 followed by 9 digits (5+5, optional separator).
_IN_PHONE_RE = re.compile(r"(?<![\w+-])((?:\+91|0091)[\s-]?|0)?[6-9]\d{4}[\s-]?\d{5}(?!\w|[.-]\d)")
# International (E.164-style): + then 8 to 15 digits, optional separators between digits.
_E164_RE = re.compile(r"(?<![\w+-])\+[1-9](?:[\s.-]?\d){7,14}(?!\w|[.-]\d)")
# Words that mean "this digit string is an ID, not a phone number".
_PHONE_STOPLIST = re.compile(
    r"\b(?:order|invoice|inv|id|ref|reference|txn|transaction|tracking|awb|ticket|"
    r"serial|sku|timestamp|ts|epoch|account|acct)\b",
    re.IGNORECASE,
)
_STOPLIST_WINDOW = 24


def detect_phone(text: str) -> list[Detection]:
    found: list[Detection] = []
    for m in _IN_PHONE_RE.finditer(text):
        prefix = m.group(1) or ""
        strong = prefix.startswith(("+91", "0091"))
        stoplist_context = text[max(0, m.start() - _STOPLIST_WINDOW) : m.start()]
        if not strong and _PHONE_STOPLIST.search(stoplist_context):
            continue
        found.append(
            Detection(
                FindingType.PII_PHONE,
                "PII-PHONE-IN-001",
                m.start(),
                m.end(),
                0.9 if strong else 0.7,
            )
        )
    in_spans = [(d.start, d.end) for d in found]
    for m in _E164_RE.finditer(text):
        if any(m.start() < e and s < m.end() for s, e in in_spans):
            continue  # already reported as an Indian number
        found.append(
            Detection(FindingType.PII_PHONE, "PII-PHONE-E164-001", m.start(), m.end(), 0.7)
        )
    return sorted(found, key=lambda d: d.start)


# Only a neighbouring DIGIT rules a match out. The lookahead lets candidates overlap,
# so an Aadhaar next to other digit groups is still found.
_AADHAAR_RE = re.compile(r"(?<![0-9])(?=([2-9][0-9]{3}([ -]?)[0-9]{4}\2[0-9]{4})(?![0-9]))")


def detect_aadhaar(text: str) -> list[Detection]:
    spans: list[tuple[int, int]] = []
    for m in _AADHAAR_RE.finditer(text):
        digits = m.group(1).replace(" ", "").replace("-", "")
        if not is_valid_aadhaar(digits):  # a bad Verhoeff check digit means "not an Aadhaar"
            continue
        start, end = m.span(1)
        if spans and start < spans[-1][1]:  # overlapping candidates become one span
            spans[-1] = (spans[-1][0], end)
        else:
            spans.append((start, end))
    return [
        Detection(FindingType.PII_AADHAAR, "PII-AADHAAR-VERHOEFF", s, e, 0.95) for s, e in spans
    ]


# --- PAN ---------------------------------------------------------------------------
_PAN_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]{5}[0-9]{4}[A-Za-z](?![A-Za-z0-9])")


def detect_pan(text: str) -> list[Detection]:
    found: list[Detection] = []
    for m in _PAN_RE.finditer(text):
        if is_valid_pan(m.group()):  # the 4th letter must be a real holder type
            found.append(Detection(FindingType.PII_PAN, "PII-PAN-001", m.start(), m.end(), 0.9))
    return found


# --- Payment card ------------------------------------------------------------------
# Cards often sit next to other numbers (a CVV, an expiry date, a second card), so we split
# a run of digit groups apart and test each stretch of whole groups.
_DIGIT_GROUP_RE = re.compile(r"[0-9]+")  # one character class: linear time
_CARD_MIN_DIGITS = 13
_CARD_MAX_DIGITS = 19
# Inside a longer run, shorter groups do not count as part of a card (fewer false positives).
_MIN_SPLIT_GROUP = 3


def _digit_runs(text: str) -> Iterator[list[re.Match[str]]]:
    """Digit groups joined by a single space or hyphen."""
    run: list[re.Match[str]] = []
    for m in _DIGIT_GROUP_RE.finditer(text):
        if run and not (m.start() - run[-1].end() == 1 and text[run[-1].end()] in " -"):
            yield run
            run = []
        run.append(m)
    if run:
        yield run


def _is_card(digits: str) -> bool:
    # Luhn first: it is fast and rejects about nine candidates in ten.
    return is_valid_card(digits) and card_network(digits) is not None


def _card_spans(run: list[re.Match[str]]) -> Iterator[tuple[int, int]]:
    groups = [m.group() for m in run]
    count = len(groups)
    # The whole run, however it is grouped.
    if count <= _CARD_MAX_DIGITS and _is_card("".join(groups)):
        yield run[0].start(), run[-1].end()
    # Stretches of whole groups inside the run. Each loop stops after at most 19 digits.
    for i in range(count):
        digits = ""
        for j in range(i, count):
            group = groups[j]
            if len(group) < _MIN_SPLIT_GROUP:
                break
            digits += group
            size = len(digits)
            if size < _CARD_MIN_DIGITS:
                continue
            if size > _CARD_MAX_DIGITS:
                break
            if _is_card(digits):
                yield run[i].start(), run[j].end()


def _glued_card_spans(run: list[re.Match[str]]) -> Iterator[tuple[int, int]]:
    """Cards written back to back, even when two of them share one digit group."""
    # Cards can only share a digit group if that group is longer than a normal one (6).
    # Other boundaries are covered by _card_spans, so skip the slow search.
    if all(len(m.group()) <= 6 for m in run):
        return
    digits = "".join(m.group() for m in run)
    starts: dict[int, int] = {}  # digit position -> text offset where a group starts
    ends: dict[int, int] = {}  # digit position -> text offset where a group ends
    position = 0
    for m in run:
        starts[position] = m.start()
        position += len(m.group())
        ends[position] = m.end()
    reached: dict[int, int] = {}  # position where a card ended -> where its chain began
    for pos in range(len(digits)):
        origin = reached.get(pos, starts.get(pos))
        if origin is None:
            continue
        for end in range(pos + _CARD_MIN_DIGITS, pos + _CARD_MAX_DIGITS + 1):
            if end > len(digits) or not _is_card(digits[pos:end]):
                continue
            if pos in reached and end in ends:
                yield origin, ends[end]
            reached[end] = min(origin, reached.get(end, origin))


def detect_card(text: str) -> list[Detection]:
    spans: set[tuple[int, int]] = set()
    for run in _digit_runs(text):
        width = run[-1].end() - run[0].start()
        if width < _CARD_MIN_DIGITS:
            continue  # too short to hold a card
        spans.update(_card_spans(run))
        if 2 * _CARD_MIN_DIGITS <= width < 400:  # 200 digits plus separators
            spans.update(_glued_card_spans(run))
    return [Detection(FindingType.PII_CARD, "PII-CARD-LUHN", s, e, 0.9) for s, e in sorted(spans)]


def detect_pii(text: str) -> list[Detection]:
    """Run every PII detector and return clean, non-overlapping detections, in text order."""
    return resolve_overlaps(
        [
            *detect_email(text),
            *detect_phone(text),
            *detect_aadhaar(text),
            *detect_pan(text),
            *detect_card(text),
        ]
    )
