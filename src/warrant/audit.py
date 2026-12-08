"""Append-only audit events. Argument values are salted hashes unless audit_raw is set."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


class AuditLog:
    def __init__(
        self,
        path: str | Path | None = None,
        *,
        salt: bytes = b"warrant",
        audit_raw: bool = False,
    ):
        self.path = Path(path) if path is not None else None
        self.salt = salt
        self.audit_raw = audit_raw
        self.events: list[dict[str, Any]] = []

    def hash_value(self, value: Any) -> str:
        encoded = json.dumps(value, sort_keys=True, default=str).encode()
        return hashlib.sha256(self.salt + b"|" + encoded).hexdigest()

    def record(self, event: str, **fields: Any) -> dict[str, Any]:
        stored: dict[str, Any] = {"event": event}
        for key, value in fields.items():
            if key == "args" and not self.audit_raw:
                pairs = value.items() if isinstance(value, dict) else []
                stored["arg_hashes"] = {str(name): self.hash_value(item) for name, item in pairs}
            else:
                stored[key] = value
        self.events.append(stored)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(stored, sort_keys=True, default=str) + "\n")
        return stored
