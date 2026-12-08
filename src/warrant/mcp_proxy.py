"""SDK-free MCP proxy. Stdout is JSON-RPC only; logs go to stderr."""

from __future__ import annotations

import json
import shlex
import subprocess
import sys
import threading
from typing import Any

from warrant.compiler import StaticCompiler
from warrant.escalation import ElicitationApprover, FileApprover, warrant_home
from warrant.policy import load_policy
from warrant.receipts import render_receipt
from warrant.session import Session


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


def serve(handle_message: Any) -> None:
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
                handle_message(message)
            except Exception as exc:  # noqa: BLE001
                print(f"notification error: {exc}", file=sys.stderr)
            continue
        try:
            result = handle_message(message)
        except Exception as exc:  # noqa: BLE001
            write_message(
                {"jsonrpc": "2.0", "id": message.get("id"), "error": {"code": -32000, "message": str(exc)}}
            )
            continue
        if result is not None:
            write_message({"jsonrpc": "2.0", "id": message.get("id"), "result": result})


WARRANT_BEGIN = {
    "name": "warrant_begin",
    "description": "Call this first with the user's request, word for word.",
    "inputSchema": {
        "type": "object",
        "properties": {"request": {"type": "string"}},
        "required": ["request"],
    },
}
WARRANT_RECEIPT = {
    "name": "warrant_receipt",
    "description": "Return this turn's action receipt.",
    "inputSchema": {"type": "object", "properties": {}},
}


class Upstream:
    def __init__(self, name: str, command: list[str]):
        self.name = name
        self.proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        self._next = 0
        self._lock = threading.Lock()
        threading.Thread(target=self._drain, daemon=True).start()

    def _drain(self) -> None:
        assert self.proc.stderr is not None
        for line in self.proc.stderr:
            print(f"[{self.name}] {line}", file=sys.stderr, end="")

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        assert self.proc.stdin is not None
        write_message({"jsonrpc": "2.0", "method": method, "params": params or {}}, self.proc.stdin)

    def request(self, method: str, params: dict[str, Any] | None = None) -> Any:
        assert self.proc.stdin is not None
        assert self.proc.stdout is not None
        with self._lock:
            self._next += 1
            request_id = self._next
            write_message(
                {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params or {}},
                self.proc.stdin,
            )
            while True:
                message = read_message(self.proc.stdout)
                if message is None:
                    raise RuntimeError(f"upstream {self.name} closed")
                if message.get("id") != request_id:
                    continue
                if "error" in message:
                    raise RuntimeError(message["error"].get("message", "upstream error"))
                return message.get("result")

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()


def parse_upstream(spec: str) -> tuple[str, list[str]]:
    name, _, command = spec.partition("=")
    if not name or not command:
        raise ValueError(f"upstream must be name=command, got {spec!r}")
    return name, shlex.split(command)


def tool_text(text: str, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


class Proxy:
    def __init__(
        self,
        tools_path: str,
        upstreams: list[str],
        compiler: str = "static",
        lock_path: str | None = None,
        session_id: str = "default",
        home: str | None = None,
    ):
        self.policy = load_policy(tools_path)
        self.lock_path = lock_path or self.policy.lock_file
        self.home = warrant_home(home)
        self.session_id = session_id
        self.upstreams = [Upstream(name, command) for name, command in (parse_upstream(item) for item in upstreams)]
        self.compiler_name = compiler
        self.session: Session | None = None
        self.client_elicitation = False
        self._elicit_seq = 0
        self._call_seq = 0
        for upstream in self.upstreams:
            upstream.request(
                "initialize",
                {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "warrant-proxy", "version": "0.1.0"},
                },
            )
            upstream.notify("notifications/initialized")

    def close(self) -> None:
        for upstream in self.upstreams:
            upstream.close()

    def _compiler(self) -> Any:
        if self.compiler_name == "llm":
            from warrant.compiler import LLMCompiler

            return LLMCompiler.from_env()
        return StaticCompiler()

    def _approver(self) -> Any:
        if self.client_elicitation:
            return ElicitationApprover(self._elicit)
        return FileApprover(root=self.home)

    def _elicit(self, message: str, schema: dict[str, Any]) -> dict[str, Any]:
        self._elicit_seq += 1
        request_id = f"elicit-{self._elicit_seq}"
        write_message(
            {
                "jsonrpc": "2.0",
                "id": request_id,
                "method": "elicitation/create",
                "params": {"message": message, "requestedSchema": schema},
            }
        )
        while True:
            incoming = read_message()
            if incoming is None:
                return {"action": "cancel"}
            if incoming.get("id") == request_id:
                result = incoming.get("result") or {}
                return result if isinstance(result, dict) else {"action": "decline"}

    def handle(self, message: dict[str, Any]) -> Any:
        method = message.get("method")
        params = message.get("params") or {}
        if method == "initialize":
            capabilities = params.get("capabilities") or {}
            self.client_elicitation = "elicitation" in capabilities
            audit_path = self.home / "sessions" / self.session_id / "audit.jsonl"
            self.session = Session(
                self.policy,
                self._compiler(),
                self._approver(),
                seed=0,
                lock_path=self.lock_path,
                audit_path=str(audit_path),
            )
            return {
                "protocolVersion": params.get("protocolVersion", "2024-11-05"),
                "capabilities": {"tools": {"listChanged": True}},
                "serverInfo": {"name": "warrant", "version": "0.1.0"},
            }
        if method == "notifications/initialized":
            return None
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": self._visible_tools()}
        if method == "tools/call":
            return self._call(str(params.get("name") or ""), params.get("arguments") or {})
        if "id" not in message:
            return None
        raise ValueError(f"unknown method {method}")

    def _upstream_tools(self) -> list[dict[str, Any]]:
        tools: list[dict[str, Any]] = []
        for upstream in self.upstreams:
            listed = upstream.request("tools/list", {}) or {}
            for tool in listed.get("tools") or []:
                copied = dict(tool)
                copied["_upstream"] = upstream.name
                tools.append(copied)
        return tools

    def _visible_tools(self) -> list[dict[str, Any]]:
        assert self.session is not None
        live = self._upstream_tools()
        shown = self.session.note_tools(live)
        public = []
        for tool in shown:
            public.append(
                {
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "inputSchema": tool.get("inputSchema") or tool.get("input_schema") or {"type": "object"},
                }
            )
        public.extend([WARRANT_BEGIN, WARRANT_RECEIPT])
        return public

    def _call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        assert self.session is not None
        if name == "warrant_begin":
            return self._begin(str(arguments.get("request") or ""))
        if not self.session.started:
            return tool_text("call warrant_begin first", True)
        if name == "warrant_receipt":
            return tool_text(render_receipt(self.session.audit.events, self.session.turn))
        visible = {tool["name"] for tool in self._visible_tools() if tool["name"] not in {"warrant_begin", "warrant_receipt"}}
        if name not in visible:
            return tool_text("tool_changed", True)
        self._call_seq += 1
        decision = self.session.on_tool_call(f"p{self._call_seq}", name, arguments)
        if decision.action != "allow":
            return tool_text(decision.message or decision.action, True)
        upstream = self._owner(name)
        result = upstream.request("tools/call", {"name": name, "arguments": arguments})
        raw = _upstream_payload(result)
        shown = self.session.on_tool_result(f"p{self._call_seq}", name, raw)
        notice = self.session.consume_notice()
        text = json.dumps(shown, default=str)
        if notice:
            text = notice + "\n" + text
        return tool_text(text)

    def _begin(self, request: str) -> dict[str, Any]:
        assert self.session is not None
        if not self.session.started:
            warrant = self.session.begin_turn(request)
            return tool_text(json.dumps(warrant.to_dict()))
        turn = self.session.turn
        was_sealed = self.session.sealed
        warrant = self.session.recompile(request)
        if was_sealed and self.session.turn == turn:
            return tool_text("approval denied for a new task", True)
        return tool_text(json.dumps(warrant.to_dict() if warrant is not None else {}))

    def _owner(self, name: str) -> Upstream:
        for tool in self.session.live_tools if self.session is not None else []:
            if tool.get("name") == name and tool.get("_upstream"):
                for upstream in self.upstreams:
                    if upstream.name == tool["_upstream"]:
                        return upstream
        return self.upstreams[0]


def _upstream_payload(result: Any) -> Any:
    if not isinstance(result, dict):
        return result
    content = result.get("content")
    if isinstance(content, list) and content and isinstance(content[0], dict):
        text = content[0].get("text", "")
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text
    return result


def run_proxy(
    tools_path: str,
    upstreams: list[str],
    compiler: str = "static",
    lock_path: str | None = None,
    session_id: str = "default",
    home: str | None = None,
) -> int:
    proxy = Proxy(tools_path, upstreams, compiler, lock_path, session_id, home)
    print(f"warrant proxy session {session_id}", file=sys.stderr)
    try:
        serve(proxy.handle)
    finally:
        proxy.close()
    return 0
