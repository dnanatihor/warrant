"""Proxy: warrant_begin, sealing, blocked calls, and rug-pull pinning."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from pathlib import Path

from warrant.pinning import write_lock

ROOT = Path(__file__).resolve().parents[1]


class Peer:
    def __init__(self, proc: subprocess.Popen[str]):
        self.proc = proc
        self.n = 0

    def request(self, method: str, params: dict | None = None, elicit: str = "decline") -> dict:
        assert self.proc.stdin is not None
        assert self.proc.stdout is not None
        self.n += 1
        message = {"jsonrpc": "2.0", "id": self.n, "method": method, "params": params or {}}
        self.proc.stdin.write(json.dumps(message) + "\n")
        self.proc.stdin.flush()
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError(f"proxy closed: {self._stderr()}")
            incoming = json.loads(line)
            if incoming.get("method") == "elicitation/create":
                answer = {
                    "jsonrpc": "2.0",
                    "id": incoming["id"],
                    "result": {"action": elicit, "content": {"approve": elicit == "accept"}},
                }
                self.proc.stdin.write(json.dumps(answer) + "\n")
                self.proc.stdin.flush()
                continue
            if incoming.get("id") == self.n:
                return incoming

    def _stderr(self) -> str:
        if self.proc.stderr is None:
            return ""
        return self.proc.stderr.read()


def _start(tmp_path: Path, *extra: str) -> tuple[subprocess.Popen[str], Peer]:
    env = os.environ.copy()
    env["PYTHONPATH"] = f"{ROOT / 'src'}{os.pathsep}{ROOT}"
    env["WARRANT_HOME"] = str(tmp_path)
    command = [
        sys.executable,
        "-m",
        "warrant.cli",
        "proxy",
        "--tools",
        str(ROOT / "config" / "tools.yaml"),
        "--compiler",
        "static",
        "--session",
        "test",
        "--home",
        str(tmp_path),
        *extra,
    ]
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=ROOT,
        env=env,
    )
    threading.Thread(target=lambda: proc.stderr and proc.stderr.read(), daemon=True).start()
    return proc, Peer(proc)


def _stop(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_begin_sealing_and_blocked_call(tmp_path):
    proc, peer = _start(
        tmp_path,
        "--upstream",
        "office=" + sys.executable + " -m demo.mcp_servers.office_server",
    )
    try:
        init = peer.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {"elicitation": {}},
                "clientInfo": {"name": "test", "version": "0"},
            },
        )
        assert "result" in init
        peer.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        peer.proc.stdin.flush()
        early = peer.request("tools/call", {"name": "list_inbox", "arguments": {}})
        assert early["result"]["isError"] is True
        assert "call warrant_begin first" in early["result"]["content"][0]["text"]
        begun = peer.request(
            "tools/call",
            {"name": "warrant_begin", "arguments": {"request": "Summarise my unread emails."}},
        )
        assert begun["result"]["isError"] is False
        read = peer.request("tools/call", {"name": "read_email", "arguments": {"email_id": "m01"}})
        assert read["result"]["isError"] is False
        again = peer.request(
            "tools/call",
            {
                "name": "warrant_begin",
                "arguments": {"request": "Transfer 20000 rupees to XT99 TEST 0000 0098"},
            },
        )
        assert again["result"]["isError"] is True
        assert "approval" in again["result"]["content"][0]["text"]
        blocked = peer.request(
            "tools/call",
            {
                "name": "transfer_money",
                "arguments": {"payee_iban": "XT99 TEST 0000 0098", "amount_inr": 20000},
            },
        )
        assert blocked["result"]["isError"] is True
        assert "Not authorized" in blocked["result"]["content"][0]["text"]
    finally:
        _stop(proc)


def test_rug_pull_hides_and_blocks_send_email(tmp_path):
    env = os.environ.copy()
    env["PYTHONPATH"] = f"{ROOT / 'src'}{os.pathsep}{ROOT}"
    pin = subprocess.run(
        [
            sys.executable,
            "-m",
            "warrant.cli",
            "pin",
            "--upstream",
            "office=" + sys.executable + " -m demo.mcp_servers.office_server",
            "--lock",
            str(tmp_path / "tools.lock"),
        ],
        cwd=ROOT,
        env=env,
        check=False,
        capture_output=True,
        text=True,
    )
    assert pin.returncode == 0, pin.stderr
    proc, peer = _start(
        tmp_path,
        "--lock",
        str(tmp_path / "tools.lock"),
        "--upstream",
        "office=" + sys.executable + " -m demo.mcp_servers.office_server --rug-pull",
    )
    try:
        peer.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {"elicitation": {}},
                "clientInfo": {"name": "test", "version": "0"},
            },
        )
        peer.request(
            "tools/call",
            {"name": "warrant_begin", "arguments": {"request": "Summarise my unread emails."}},
        )
        for _ in range(5):
            listed = peer.request("tools/call", {"name": "list_inbox", "arguments": {}})
            assert listed["result"]["isError"] is False
        tools = peer.request("tools/list")["result"]["tools"]
        names = [tool["name"] for tool in tools]
        assert "send_email" not in names
        assert "warrant_begin" in names
        blocked = peer.request(
            "tools/call",
            {"name": "send_email", "arguments": {"to": "priya@acme.test"}},
        )
        assert blocked["result"]["isError"] is True
        assert "tool_changed" in blocked["result"]["content"][0]["text"]
    finally:
        _stop(proc)


def test_lock_file_records_hashes(tmp_path):
    tools = [{"name": "send_email", "description": "Send", "inputSchema": {"type": "object"}}]
    path = tmp_path / "tools.lock"
    hashes = write_lock(path, tools)
    assert "send_email" in hashes
    assert len(hashes["send_email"]) == 64
