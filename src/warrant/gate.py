"""Call gate. The decision type lives here; the check is filled in with the gate."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Decision:
    action: str
    grant_id: str | None = None
    reasons: list[str] = field(default_factory=list)
    provenance: list[Any] = field(default_factory=list)
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "grant_id": self.grant_id,
            "reasons": list(self.reasons),
            "provenance": list(self.provenance),
            "message": self.message,
        }
