"""`warrant` command: proxy, approve, deny, pin, receipts."""

from __future__ import annotations

import argparse
import json
import sys

from warrant.escalation import resolve_pending, warrant_home
from warrant.mcp_proxy import Upstream, parse_upstream, run_proxy
from warrant.pinning import write_lock
from warrant.receipts import render_receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="warrant")
    sub = parser.add_subparsers(dest="command", required=True)

    proxy = sub.add_parser("proxy", help="run the MCP proxy")
    proxy.add_argument("--tools", required=True)
    proxy.add_argument("--compiler", choices=("static", "llm"), default="llm")
    proxy.add_argument("--upstream", action="append", required=True)
    proxy.add_argument("--lock")
    proxy.add_argument("--session", default="default")
    proxy.add_argument("--home")

    approve = sub.add_parser("approve", help="approve a pending grant")
    approve.add_argument("grant_id")
    approve.add_argument("--home")

    deny = sub.add_parser("deny", help="deny a pending grant")
    deny.add_argument("grant_id")
    deny.add_argument("--home")

    pin = sub.add_parser("pin", help="record upstream tool description hashes")
    pin.add_argument("--upstream", action="append", required=True)
    pin.add_argument("--lock")
    pin.add_argument("--tools")

    receipts = sub.add_parser("receipts", help="print receipts from a session audit log")
    receipts.add_argument("--session", required=True)
    receipts.add_argument("--home")

    args = parser.parse_args(argv)
    if args.command == "proxy":
        return run_proxy(args.tools, args.upstream, args.compiler, args.lock, args.session, args.home)
    if args.command == "approve":
        path = resolve_pending(args.grant_id, "approve", args.home)
        print(path)
        return 0
    if args.command == "deny":
        path = resolve_pending(args.grant_id, "deny", args.home)
        print(path)
        return 0
    if args.command == "pin":
        return _pin(args.upstream, args.lock or "tools.lock")
    if args.command == "receipts":
        return _receipts(args.session, args.home)
    return 1


def _pin(upstreams: list[str], lock_path: str) -> int:
    opened: list[Upstream] = []
    tools: list[dict] = []
    try:
        for spec in upstreams:
            name, command = parse_upstream(spec)
            upstream = Upstream(name, command)
            opened.append(upstream)
            upstream.request(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "warrant-pin", "version": "0.1.0"},
                },
            )
            upstream.notify("notifications/initialized")
            listed = upstream.request("tools/list", {}) or {}
            tools.extend(listed.get("tools") or [])
    finally:
        for upstream in opened:
            upstream.close()
    write_lock(lock_path, tools)
    print(f"pinned {len(tools)} tools to {lock_path}", file=sys.stderr)
    return 0


def _receipts(session_id: str, home: str | None) -> int:
    path = warrant_home(home) / "sessions" / session_id / "audit.jsonl"
    if not path.is_file():
        print(f"no audit log for session {session_id}", file=sys.stderr)
        return 1
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    turns = sorted({event.get("turn") for event in events if isinstance(event.get("turn"), int)})
    if not turns:
        print("Actions this turn\n")
        return 0
    for turn in turns:
        sys.stdout.write(render_receipt(events, turn))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
