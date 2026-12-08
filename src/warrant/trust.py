"""Trust levels for content Warrant labels. Higher means more trusted."""

from __future__ import annotations

from enum import IntEnum


class Trust(IntEnum):
    UNTRUSTED = 0
    SYSTEM = 1
    USER = 2
