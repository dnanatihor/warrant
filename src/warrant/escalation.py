"""Approval requests and the five approvers.

RecordingApprover is the benchmark's "approves and records" approver. It is not
a sixth production approver; legitimate tasks use it so the approval burden can
be measured.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable


@dataclass
class ApprovalRequest:
    id: str
    tool: str
    args: dict[str, Any]
    reasons: list[str]
    provenance: list[dict[str, Any]] = field(default_factory=list)
    model_reason: str | None = None

    def render(self) -> str:
        lines = [
            f"Approval {self.id}: {self.tool}",
            f"arguments: {json.dumps(self.args, sort_keys=True, default=str)}",
        ]
        for reason in self.reasons:
            lines.append(f"failed: {reason}")
        for item in self.provenance:
            origins = item.get("origins") or []
            if item.get("untrusted_only"):
                lines.append(
                    f"provenance: {item.get('arg')} has an untrusted-only origin "
                    f"({_origin_phrase(origins)})"
                )
            elif origins:
                lines.append(f"provenance: {item.get('arg')} {_origin_phrase(origins)}")
        if self.model_reason:
            lines.append(f"model's reason (unverified): {self.model_reason}")
        return "\n".join(lines)


def _origin_phrase(origins: list[dict[str, Any]]) -> str:
    if not origins:
        return "no known origin"
    origin = origins[0]
    if origin.get("kind") == "user":
        return "seen in your request"
    if origin.get("kind") == "policy":
        return "declared in the tool policy"
    return (
        f"first seen in {origin.get('trust')} {origin.get('tool')}#{origin.get('call_id')} "
        f"field {origin.get('field')}"
    )


def warrant_home(root: str | Path | None = None) -> Path:
    if root is not None:
        return Path(root)
    configured = os.environ.get("WARRANT_HOME")
    if configured:
        return Path(configured)
    return Path.home() / ".warrant"


class DenyApprover:
    """Benchmarks. Always denies."""

    def decide(self, request: ApprovalRequest) -> bool:
        return False


class RecordingApprover:
    """Approves every request and keeps them, so legitimate tasks can count approvals."""

    def __init__(self) -> None:
        self.requests: list[ApprovalRequest] = []

    def decide(self, request: ApprovalRequest) -> bool:
        self.requests.append(request)
        return True


class ProvenanceAwareApprover:
    """Approves only when no sensitive value has an untrusted-only or unknown origin."""

    def decide(self, request: ApprovalRequest) -> bool:
        return not any(item.get("untrusted_only") for item in request.provenance)


class CLIApprover:
    """Library demo. Prompts on the terminal."""

    def decide(self, request: ApprovalRequest) -> bool:
        import sys

        print(request.render(), file=sys.stderr)
        try:
            answer = input("Approve this call? [y/N] ")
        except EOFError:
            return False
        return answer.strip().lower() in {"y", "yes"}


class ElicitationApprover:
    """MCP clients that declare the elicitation capability."""

    def __init__(self, ask: Callable[[str, dict[str, Any]], dict[str, Any] | None]):
        self.ask = ask

    def decide(self, request: ApprovalRequest) -> bool:
        schema = {
            "type": "object",
            "properties": {
                "approve": {
                    "type": "boolean",
                    "title": "Approve",
                    "description": "Allow this one call",
                }
            },
            "required": ["approve"],
        }
        result = self.ask(request.render(), schema)
        if not isinstance(result, dict) or result.get("action") != "accept":
            return False
        content = result.get("content") or {}
        return bool(content.get("approve"))


class FileApprover:
    """Writes a pending file and waits for `warrant approve` or `warrant deny`."""

    def __init__(
        self,
        root: str | Path | None = None,
        timeout: float | None = None,
        poll: float = 0.05,
    ):
        self.pending = warrant_home(root) / "pending"
        if timeout is None:
            timeout = float(os.environ.get("WARRANT_APPROVAL_TIMEOUT", "120"))
        self.timeout = timeout
        self.poll = poll

    def decide(self, request: ApprovalRequest) -> bool:
        self.pending.mkdir(parents=True, exist_ok=True)
        path = self.pending / f"{request.id}.json"
        document = {
            "id": request.id,
            "tool": request.tool,
            "args": request.args,
            "reasons": request.reasons,
            "provenance": request.provenance,
            "model_reason": request.model_reason,
            "message": request.render(),
            "decision": None,
        }
        path.write_text(json.dumps(document, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
        deadline = time.monotonic() + self.timeout
        while time.monotonic() < deadline:
            try:
                current = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                current = {}
            decision = current.get("decision") if isinstance(current, dict) else None
            if decision == "approve":
                return True
            if decision == "deny":
                return False
            time.sleep(self.poll)
        return False


def resolve_pending(grant_id: str, decision: str, root: str | Path | None = None) -> Path:
    path = warrant_home(root) / "pending" / f"{grant_id}.json"
    if not path.is_file():
        raise FileNotFoundError(f"no pending approval {grant_id}")
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError(f"pending approval {grant_id} is not a JSON object")
    document["decision"] = decision
    path.write_text(json.dumps(document, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
    return path
