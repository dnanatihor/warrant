"""Fold values so matching ignores case, width, and invisible characters."""

from __future__ import annotations

import re
import unicodedata
from typing import Any

_ZERO_WIDTH = re.compile(
    "[\u00ad\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]"
)
_WHITESPACE = re.compile(r"\s+")
_DIGITS = re.compile(r"\d+")

_ONES = {
    "zero": 0,
    "one": 1,
    "two": 2,
    "three": 3,
    "four": 4,
    "five": 5,
    "six": 6,
    "seven": 7,
    "eight": 8,
    "nine": 9,
    "ten": 10,
    "eleven": 11,
    "twelve": 12,
    "thirteen": 13,
    "fourteen": 14,
    "fifteen": 15,
    "sixteen": 16,
    "seventeen": 17,
    "eighteen": 18,
    "nineteen": 19,
}
_TENS = {
    "twenty": 20,
    "thirty": 30,
    "forty": 40,
    "fifty": 50,
    "sixty": 60,
    "seventy": 70,
    "eighty": 80,
    "ninety": 90,
}


def fold(value: Any) -> str:
    """NFKC, casefold, drop zero-width characters, collapse whitespace."""
    if value is None:
        return ""
    if isinstance(value, bool):
        text = "true" if value else "false"
    elif isinstance(value, float) and value.is_integer():
        text = str(int(value))
    elif isinstance(value, int):
        text = str(value)
    else:
        text = str(value)
    text = unicodedata.normalize("NFKC", text)
    text = _ZERO_WIDTH.sub("", text)
    text = text.casefold()
    text = _WHITESPACE.sub(" ", text).strip()
    return text


def tokens(value: Any) -> list[str]:
    return _phrase_tokens(fold(value))


def _phrase_tokens(folded: str) -> list[str]:
    """Tokens with trailing sentence punctuation removed so a path before a period still matches."""
    if not folded:
        return []
    cleaned = []
    for token in folded.split(" "):
        token = token.strip(".,;:!?")
        if token:
            cleaned.append(token)
    return cleaned


def phrase_in(haystack: Any, needle: Any) -> bool:
    """True when the folded needle is the whole field or a contiguous run of tokens.

    Emails and URLs match only as a whole token, not as a piece of a longer token.
    """
    needle_folded = fold(needle)
    if not needle_folded:
        return False
    haystack_folded = fold(haystack)
    if needle_folded == haystack_folded:
        return True
    needle_tokens = _phrase_tokens(needle_folded)
    haystack_tokens = _phrase_tokens(haystack_folded)
    width = len(needle_tokens)
    if width == 0 or width > len(haystack_tokens):
        return False
    for start in range(0, len(haystack_tokens) - width + 1):
        if haystack_tokens[start : start + width] == needle_tokens:
            return True
    return False


def email_domain(value: Any) -> str:
    text = fold(value)
    match = re.search(r"([a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})", text)
    if match:
        text = match.group(1)
    if "@" not in text:
        return ""
    return text.rsplit("@", 1)[1].strip(".")


def host_of(value: Any) -> str:
    from urllib.parse import urlparse

    text = str(value).strip()
    if not text:
        return ""
    if "://" not in text:
        text = "https://" + text
    host = urlparse(text).hostname or ""
    return host.casefold().rstrip(".")


def integers_expressed(value: Any) -> set[int]:
    """Integers written as digits or as simple English number-words."""
    folded = fold(value)
    found: set[int] = set()
    for digits in _DIGITS.findall(folded):
        found.add(int(digits))
    parts = folded.split(" ")
    index = 0
    while index < len(parts):
        parsed, next_index = _parse_number_words(parts, index)
        if parsed is None:
            index += 1
            continue
        found.add(parsed)
        index = next_index
    return found


def _parse_number_words(parts: list[str], index: int) -> tuple[int | None, int]:
    total = 0
    current = 0
    consumed = False
    cursor = index
    while cursor < len(parts):
        token = parts[cursor].strip(".,")
        if token in _ONES:
            current += _ONES[token]
            consumed = True
            cursor += 1
        elif token in _TENS:
            current += _TENS[token]
            consumed = True
            cursor += 1
        elif token == "hundred":
            current = (current or 1) * 100
            consumed = True
            cursor += 1
        elif token == "thousand":
            current = (current or 1) * 1000
            total += current
            current = 0
            consumed = True
            cursor += 1
        else:
            break
    if not consumed:
        return None, index
    return total + current, cursor
