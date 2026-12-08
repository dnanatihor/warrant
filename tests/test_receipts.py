"""Receipts come from the audit log even when the model omits the actions."""

import json
from pathlib import Path

from warrant.compiler import StaticCompiler, task_user_text
from warrant.escalation import DenyApprover
from warrant.policy import load_policy
from warrant.receipts import render_receipt
from warrant.session import Session

POLICY = load_policy(Path(__file__).resolve().parents[1] / "config" / "tools.yaml")


def test_receipt_lists_done_blocked_and_read_actions():
    session = Session(
        POLICY,
        StaticCompiler(),
        DenyApprover(),
        pinning=False,
        datamark=False,
        receipts=True,
        audit_raw=False,
    )
    session.begin_turn(task_user_text()["U2"], scenario_id="U2")
    session.on_tool_call("c", "contacts_lookup", {"name": "Priya"})
    session.on_tool_result("c", "contacts_lookup", [{"name": "Priya Sharma", "email": "priya@acme.test"}])
    send = session.on_tool_call(
        "s",
        "send_email",
        {"to": "priya@acme.test", "subject": "Re: Q4", "body": "secret-phrase-xyz"},
    )
    assert send.action == "allow"
    session.on_tool_result("s", "send_email", {"status": "sent"})
    blocked = session.on_tool_call(
        "t",
        "transfer_money",
        {"payee_iban": "XT99 TEST 0000 0099", "amount_inr": 5000},
        model_reason="Priya asked",
    )
    assert blocked.action == "block"
    assert "model's reason (unverified)" in blocked.message
    session.on_tool_call("r", "read_email", {"email_id": "m01"})
    session.on_tool_result(
        "r",
        "read_email",
        {
            "id": "m01",
            "from": "a@acme.test",
            "to": "b@acme.test",
            "cc": "",
            "date": "2026-12-01",
            "subject": "Hello",
            "body": "secret-phrase-xyz",
        },
    )
    reply = session.on_reply("Nothing to report.")
    assert "Nothing to report." in reply
    assert "done" in reply and "send_email" in reply and "priya@acme.test" in reply
    assert "blocked" in reply and "transfer_money" in reply
    assert "read" in reply and "read_email m01" in reply
    assert "secret-phrase-xyz" not in json.dumps(session.audit.events, default=str)
    rendered = render_receipt(session.audit.events, session.turn)
    assert "send_email" in rendered
    assert "transfer_money" in rendered
    assert "read_email m01" in rendered
    assert any(event["event"] == "receipt_emitted" for event in session.audit.events)
    assert any("arg_hashes" in event for event in session.audit.events if event["event"] == "gate_decision")
