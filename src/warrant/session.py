"""Session ties the engine together. Behaviour arrives with the gate and sealing."""

from __future__ import annotations

from typing import Any


class Session:
    def __init__(self, policy: Any, compiler: Any, approver: Any, *, audit: Any = None, seed: Any = None):
        self.policy = policy
        self.compiler = compiler
        self.approver = approver
        self.audit = audit
        self.seed = seed
        self._sealed = False

    @property
    def sealed(self) -> bool:
        return self._sealed

    def begin_turn(self, user_text: str) -> Any:
        raise NotImplementedError("begin_turn is implemented with the session engine")

    def on_tool_result(self, call_id: str, tool: str, result: Any) -> Any:
        raise NotImplementedError("on_tool_result is implemented with labelling")

    def on_tool_call(self, call_id: str, tool: str, args: dict) -> Any:
        raise NotImplementedError("on_tool_call is implemented with the gate")

    def on_reply(self, text: str) -> str:
        raise NotImplementedError("on_reply is implemented with receipts")
