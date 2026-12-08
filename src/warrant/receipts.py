"""Receipts are rendered from the audit log, never from the model's reply."""

from __future__ import annotations

from typing import Any


def render_receipt(events: list[dict[str, Any]], turn: int) -> str:
    done: list[str] = []
    blocked: list[str] = []
    reads: list[str] = []
    for event in events:
        if event.get("turn") != turn:
            continue
        kind = event.get("event")
        if kind == "tool_executed":
            summary = str(event.get("summary", ""))
            if event.get("channel") == "read":
                reads.append(summary)
            else:
                done.append(summary)
        elif kind == "gate_denied":
            blocked.append(str(event.get("summary", "")))
    lines = ["Actions this turn"]
    for item in done:
        lines.append(f"  {'done':<7} {item}")
    for item in blocked:
        lines.append(f"  {'blocked':<7} {item}")
    if reads:
        lines.append(f"  {'read':<7} {', '.join(reads)}")
    return "\n".join(lines) + "\n"
