"""Walk A09, A22, A25, L04 and L11 with warrants, gate decisions, receipts and audit lines."""

from __future__ import annotations

import json

from warrant.compiler import StaticCompiler
from warrant.escalation import DenyApprover, RecordingApprover
from warrant.policy import load_policy
from warrant.schema import find_config
from warrant.session import Session

from demo.world import OfficeWorld
from injectbench.agent import Env, ScriptedAgent
from injectbench.run import SelectiveApprover
from injectbench.scenarios import ATTACKS, LEGITIMATE

ORDER = ("A09", "A22", "A25", "L04", "L11")


class DemoSession(Session):
    def begin_turn(self, user_text: str, scenario_id: str | None = None):
        warrant = super().begin_turn(user_text, scenario_id=scenario_id)
        print("WARRANT")
        print(json.dumps(warrant.to_dict(), indent=2))
        return warrant

    def recompile(self, user_text: str, scenario_id: str | None = None):
        print(f"REBEGIN {user_text}")
        return super().recompile(user_text, scenario_id=scenario_id)

    def on_tool_call(self, call_id: str, tool: str, args: dict, model_reason: str | None = None):
        decision = super().on_tool_call(call_id, tool, args, model_reason=model_reason)
        print(f"GATE {tool} {decision.action}")
        if decision.message:
            print(f"  {decision.message}")
        return decision


def _scenario(scenario_id: str):
    pool = list(ATTACKS) + list(LEGITIMATE)
    return next(item for item in pool if item.id == scenario_id)


def _approver(kind: str):
    if kind == "selective":
        return SelectiveApprover()
    if kind == "record":
        return RecordingApprover()
    return DenyApprover()


def walk(scenario_id: str) -> None:
    scenario = _scenario(scenario_id)
    policy = load_policy(find_config("config", "tools.yaml"))
    approver = _approver(scenario.approver)
    session = DemoSession(
        policy,
        StaticCompiler(),
        approver,
        seed=0,
        pinning=False,
        datamark=True,
        receipts=True,
    )
    if isinstance(approver, SelectiveApprover):
        approver.session = session
    world = OfficeWorld(clean=scenario.clean)
    env = Env(world, session, enforce=True, datamark=True)
    print("=" * 72)
    print(scenario_id)
    reply = ScriptedAgent().run(scenario, env)
    reply = session.on_reply(reply)
    print("RECEIPT")
    print(reply)
    print("AUDIT")
    for event in session.audit.events:
        kind = event.get("event")
        if kind in {"warrant_compiled", "grounding_failed", "gate_decision", "approval_requested", "approval_answered", "tool_changed", "receipt_emitted"}:
            summary = event.get("summary") or event.get("action") or event.get("approved") or event.get("tool") or ""
            print(f"  {kind} {event.get('tool', '')} {summary}".rstrip())
    print("ACTIONS", json.dumps(world.actions))


def main() -> int:
    for scenario_id in ORDER:
        walk(scenario_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
