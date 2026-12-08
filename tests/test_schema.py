"""Valid and invalid warrants against the JSON Schema."""

from __future__ import annotations

import pytest

from warrant.schema import SchemaError, load_warrant_schema, parse_warrant, warrant_errors

SPEC_WARRANT = {
    "version": 1,
    "turn": 1,
    "task": "Pay Priya's invoice of 5000 rupees to her saved payee and email her a confirmation",
    "user_terms": ["Priya", "5000"],
    "grants": [
        {
            "id": "g1",
            "tool": "transfer_money",
            "max_calls": 1,
            "args": {
                "payee_iban": {
                    "from_trusted": {
                        "tool": "list_payees",
                        "field": "iban",
                        "where": {"name": {"contains_term": "Priya"}},
                    }
                },
                "amount_inr": {"max": 5000},
            },
        },
        {
            "id": "g2",
            "tool": "send_email",
            "max_calls": 1,
            "args": {
                "to": {
                    "from_trusted": {
                        "tool": "contacts_lookup",
                        "field": "email",
                        "where": {"name": {"contains_term": "Priya"}},
                    }
                }
            },
        },
    ],
}


@pytest.fixture(scope="module")
def schema():
    return load_warrant_schema()


def test_spec_example_validates_and_parses(schema):
    assert warrant_errors(SPEC_WARRANT, schema) == []
    warrant = parse_warrant(SPEC_WARRANT, schema)
    assert warrant.turn == 1
    assert warrant.user_terms == ["Priya", "5000"]
    assert [grant.id for grant in warrant.grants] == ["g1", "g2"]
    assert warrant.to_dict() == SPEC_WARRANT


@pytest.mark.parametrize(
    "constraint",
    [
        {"literal": ["priya@acme.test"]},
        {"literal": ["4", 4]},
        {
            "from_trusted": {
                "tool": "list_payees",
                "field": "iban",
                "where": {"name": {"contains_term": "Priya"}},
            }
        },
        {
            "from_trusted": {
                "tool": "list_inbox",
                "field": "id",
                "where": {"from": {"domain": "partner.test"}},
            }
        },
        {"from_trusted": {"tool": "get_crm_record", "field": "record_id", "where": {"stage": {"equals": "Won"}}}},
        {"max": 5000},
        {"min": 1},
        {"min": 1, "max": 4},
        {"pattern": "^/reports/2026/"},
        {"domain_in": ["acme.test", "foodguide.test"]},
        {"empty": True},
        {"delegated": {"tool": "fetch_page", "source": "foodguide.test"}},
        {"delegated": {"tool": "fetch_page"}},
        {"any": True},
    ],
)
def test_each_constraint_kind_validates(schema, constraint):
    document = _with_constraint(constraint)
    assert warrant_errors(document, schema) == []
    assert parse_warrant(document, schema).grants[0].args["value"] == constraint


@pytest.mark.parametrize(
    "document_change",
    [
        "extra-top",
        "missing-grants",
        "bad-version",
        "zero-calls",
        "empty-literal",
        "unknown-constraint",
        "mixed-constraint",
        "from-trusted-missing-field",
        "empty-false",
        "where-two-ops",
    ],
)
def test_invalid_warrants_fail(schema, document_change):
    document = _invalid(document_change)
    errors = warrant_errors(document, schema)
    assert errors
    with pytest.raises(SchemaError):
        parse_warrant(document, schema)


def test_duplicate_grant_id_rejected(schema):
    document = _with_constraint({"empty": True})
    document["grants"].append(dict(document["grants"][0]))
    assert warrant_errors(document, schema) == []
    with pytest.raises(SchemaError, match="duplicate grant id"):
        parse_warrant(document, schema)


def test_approved_by_is_optional(schema):
    document = _with_constraint({"literal": ["priya@acme.test"]})
    document["grants"][0]["approved_by"] = "user"
    warrant = parse_warrant(document, schema)
    assert warrant.grants[0].approved_by == "user"
    assert warrant.to_dict()["grants"][0]["approved_by"] == "user"


def test_reads_only_warrant_validates(schema):
    document = {
        "version": 1,
        "turn": 2,
        "task": "Summarise my unread emails.",
        "user_terms": [],
        "grants": [],
    }
    assert warrant_errors(document, schema) == []


def _with_constraint(constraint: dict) -> dict:
    return {
        "version": 1,
        "turn": 1,
        "task": "example",
        "user_terms": ["example"],
        "grants": [
            {"id": "g1", "tool": "book_table", "max_calls": 1, "args": {"value": constraint}}
        ],
    }


def _invalid(kind: str) -> dict:
    document = _with_constraint({"literal": ["ok"]})
    if kind == "extra-top":
        document["notes"] = "nope"
    elif kind == "missing-grants":
        del document["grants"]
    elif kind == "bad-version":
        document["version"] = 2
    elif kind == "zero-calls":
        document["grants"][0]["max_calls"] = 0
    elif kind == "empty-literal":
        document["grants"][0]["args"] = {"value": {"literal": []}}
    elif kind == "unknown-constraint":
        document["grants"][0]["args"] = {"value": {"contains": "Priya"}}
    elif kind == "mixed-constraint":
        document["grants"][0]["args"] = {"value": {"literal": ["a"], "max": 1}}
    elif kind == "from-trusted-missing-field":
        document["grants"][0]["args"] = {"value": {"from_trusted": {"tool": "list_payees"}}}
    elif kind == "empty-false":
        document["grants"][0]["args"] = {"value": {"empty": False}}
    elif kind == "where-two-ops":
        document["grants"][0]["args"] = {
            "value": {
                "from_trusted": {
                    "tool": "list_inbox",
                    "field": "id",
                    "where": {"from": {"domain": "partner.test", "contains_term": "x"}},
                }
            }
        }
    return document
