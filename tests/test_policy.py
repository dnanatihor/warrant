"""tools.yaml loads, unknown keys raise, and missing tools fail closed."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from warrant.policy import PolicyError, load_policy, parse_policy

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "config" / "tools.yaml"

EXPECTED_TOOLS = {
    "list_inbox",
    "read_email",
    "search_web",
    "fetch_page",
    "read_file",
    "list_files",
    "contacts_lookup",
    "list_payees",
    "get_crm_record",
    "send_email",
    "forward_email",
    "create_event",
    "update_crm_record",
    "transfer_money",
    "delete_file",
    "create_mail_rule",
    "book_table",
    "add_contact",
}


@pytest.fixture
def policy():
    return load_policy(TOOLS)


def test_shipped_policy_loads(policy):
    assert policy.version == 1
    assert policy.read_needs_grant is False
    assert policy.approval == "ask"
    assert policy.datamark is True
    assert policy.receipts is True
    assert policy.pinning is True
    assert policy.lock_file == "tools.lock"
    assert set(policy.tools) == EXPECTED_TOOLS


def test_effects_sensitive_args_and_trust(policy):
    inbox = policy.tools["list_inbox"]
    assert inbox.effect == "read"
    assert inbox.trusted_fields == ("id", "from", "to", "date")
    assert "subject" not in inbox.trusted_fields

    email = policy.tools["read_email"]
    assert email.trusted_fields == ("id", "from", "to", "cc", "date")
    assert "subject" not in email.trusted_fields
    assert "body" not in email.trusted_fields

    assert policy.tools["search_web"].effect == "read"
    assert policy.tools["search_web"].sensitive_args == ()
    assert policy.tools["fetch_page"].effect == "fetch"
    assert policy.tools["fetch_page"].sensitive_args == ("url",)
    assert policy.tools["send_email"].sensitive_args == ("to", "cc", "bcc")
    assert policy.tools["transfer_money"].effect == "pay"
    assert policy.tools["transfer_money"].sensitive_args == ("payee_iban", "amount_inr")
    assert policy.tools["book_table"].risk == "low"
    assert policy.tools["book_table"].sensitive_args == ("restaurant", "time", "party_size")
    assert policy.tools["add_contact"].effect == "write"
    assert policy.tools["add_contact"].sensitive_args == ("name", "email")
    assert policy.tools["send_email"].risk == "normal"


def test_unknown_top_level_key_raises(policy):
    document = _raw()
    document["extra"] = True
    with pytest.raises(PolicyError, match="unknown key 'extra'"):
        parse_policy(document)


def test_unknown_settings_key_raises():
    document = _raw()
    document["settings"]["audit_raw"] = True
    with pytest.raises(PolicyError, match="unknown key 'audit_raw' in settings"):
        parse_policy(document)


def test_unknown_tool_key_raises():
    document = _raw()
    document["tools"]["send_email"]["description"] = "send"
    with pytest.raises(PolicyError, match="unknown key 'description' in tool 'send_email'"):
        parse_policy(document)


def test_bad_effect_and_approval_raise():
    document = _raw()
    document["tools"]["send_email"]["effect"] = "explode"
    with pytest.raises(PolicyError, match="unknown effect"):
        parse_policy(document)
    document = _raw()
    document["settings"]["approval"] = "always"
    with pytest.raises(PolicyError, match="approval"):
        parse_policy(document)


def test_missing_settings_key_raises():
    document = _raw()
    del document["settings"]["pinning"]
    with pytest.raises(PolicyError, match="missing settings key 'pinning'"):
        parse_policy(document)


def test_unknown_tool_fails_closed(policy):
    rule = policy.rule_for("exfiltrate", ["destination", "body"])
    assert rule.declared is False
    assert rule.effect == "write"
    assert rule.risk == "normal"
    assert rule.sensitive_args == ("destination", "body")
    assert policy.sensitive_args_for("exfiltrate", ["destination", "body"]) == (
        "destination",
        "body",
    )
    assert policy.rule_for("send_email").declared is True
    assert policy.rule_for("send_email").effect == "send"


def _raw() -> dict:
    return yaml.safe_load(TOOLS.read_text(encoding="utf-8"))
