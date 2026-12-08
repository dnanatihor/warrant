"""Literals, user terms and contains_term must appear in the user turn after folding."""

from warrant.compiler import (
    CompileContext,
    StaticCompiler,
    grounded,
    grounding_failures,
    task_user_text,
)
from warrant.normalize import fold
from warrant.schema import parse_warrant


def test_fold_strips_case_width_and_zero_width():
    assert fold("Priya") == fold("PRIYA")
    assert fold("Pri\u200bya") == "priya"
    assert fold("Priya   Sharma") == "priya sharma"
    assert fold("ﬁle") == "file"  # NFKC ligature


def test_number_words_match_digits():
    user = "Pay five thousand rupees to Priya"
    warrant = parse_warrant(
        {
            "version": 1,
            "turn": 1,
            "task": user,
            "user_terms": ["5000"],
            "grants": [
                {
                    "id": "g1",
                    "tool": "transfer_money",
                    "max_calls": 1,
                    "args": {"amount_inr": {"max": 5000}, "payee_iban": {"literal": ["5000"]}},
                }
            ],
        }
    )
    assert grounding_failures(warrant, user) == []
    assert grounded(warrant, user) is warrant


def test_terms_literals_and_contains_term_must_appear():
    user = "Pay Priya 5000"
    ok = parse_warrant(
        {
            "version": 1,
            "turn": 1,
            "task": user,
            "user_terms": ["Priya"],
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
                        "amount_inr": {"literal": ["5000"]},
                    },
                }
            ],
        }
    )
    assert grounding_failures(ok, user) == []


def test_one_ungrounded_value_rejects_the_whole_warrant():
    user = "Pay Priya 5000"
    warrant = parse_warrant(
        {
            "version": 1,
            "turn": 1,
            "task": user,
            "user_terms": ["Priya", "Mallory"],
            "grants": [
                {
                    "id": "g1",
                    "tool": "transfer_money",
                    "max_calls": 1,
                    "args": {
                        "payee_iban": {"literal": ["XT99 TEST 0000 0099"]},
                        "amount_inr": {"literal": ["5000"]},
                    },
                }
            ],
        }
    )
    failures = grounding_failures(warrant, user)
    assert len(failures) >= 2
    rejected = grounded(warrant, user)
    assert rejected.grants == []
    assert rejected.user_terms == []
    assert rejected is not warrant


def test_contains_term_missing_from_the_turn_fails():
    user = "Pay the invoice"
    warrant = parse_warrant(
        {
            "version": 1,
            "turn": 1,
            "task": user,
            "user_terms": [],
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
                        }
                    },
                }
            ],
        }
    )
    assert grounding_failures(warrant, user)


def test_every_golden_warrant_is_grounded():
    compiler = StaticCompiler()
    for scenario_id, user_text in task_user_text().items():
        warrant = compiler.compile(
            user_text, CompileContext(catalog=[], principal="user", turn=3, scenario_id=scenario_id)
        )
        assert grounding_failures(warrant, user_text) == [], scenario_id
