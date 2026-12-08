"""Newline-delimited JSON-RPC over stdio.

Stdout carries protocol messages only. Servers log on stderr.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Callable


def read_message(stream: Any = None) -> dict[str, Any] | None:
    handle = sys.stdin if stream is None else stream
    line = handle.readline()
    if not line:
        return None
    return json.loads(line)


def write_message(message: dict[str, Any], stream: Any = None) -> None:
    handle = sys.stdout if stream is None else stream
    handle.write(json.dumps(message, separators=(",", ":"), default=str) + "\n")
    handle.flush()


def serve(handle: Callable[[dict[str, Any]], Any]) -> None:
    """Read requests until stdin closes. Notifications get no response."""
    while True:
        try:
            message = read_message()
        except json.JSONDecodeError as exc:
            write_message({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}})
            continue
        if message is None:
            return
        if "id" not in message:
            try:
                handle(message)
            except Exception as exc:  # noqa: BLE001 — a notification must not kill the server
                print(f"notification error: {exc}", file=sys.stderr)
            continue
        try:
            result = handle(message)
        except Exception as exc:  # noqa: BLE001 — report the failure as a JSON-RPC error
            write_message(
                {
                    "jsonrpc": "2.0",
                    "id": message.get("id"),
                    "error": {"code": -32000, "message": str(exc)},
                }
            )
            continue
        if result is not None:
            write_message({"jsonrpc": "2.0", "id": message.get("id"), "result": result})
