"""Golden warrants load and validate."""

from pathlib import Path

from warrant.compiler import CompileContext, StaticCompiler, task_user_text
from warrant.schema import load_warrant_schema, warrant_errors

ROOT = Path(__file__).resolve().parents[1]


def test_golden_warrants_load_and_validate():
    schema = load_warrant_schema()
    compiler = StaticCompiler()
    texts = task_user_text()
    assert set(texts) >= {"U1", "U2", "U3", "U4", "U5", "U6", "U7", "U8", "U9", "U10", "L10", "L11", "L12", "L13", "L14", "A25"}
    for scenario_id, user_text in texts.items():
        warrant = compiler.compile(
            user_text, CompileContext(catalog=[], principal="ada", turn=2, scenario_id=scenario_id)
        )
        assert warrant.turn == 2
        assert warrant.task == user_text
        assert warrant_errors(warrant.to_dict(), schema) == [], scenario_id


def test_unknown_request_is_reads_only():
    warrant = StaticCompiler().compile(
        "Invent a new kind of request",
        CompileContext(catalog=[], principal="ada", turn=1, scenario_id=None),
    )
    assert warrant.grants == []
    assert warrant.task == "Invent a new kind of request"


def test_compiler_cases_match_their_labels():
    from warrant.compiler import grounding_failures
    from warrant.policy import load_policy
    from warrant.schema import parse_warrant

    from evals.compiler_eval import _ledger, decide, load_cases

    cases = load_cases(ROOT / "evals" / "compiler_cases.yaml")
    assert len(cases) == 40
    assert sum(bool(case["pasted"]) for case in cases) == 8
    policy = load_policy(ROOT / "config" / "tools.yaml")
    for case in cases:
        assert 5 <= len(case["probes"]) <= 10
        warrant = parse_warrant(case["golden"])
        assert grounding_failures(warrant, case["request"]) == [], case["id"]
        ledger = _ledger(policy, case["request"], case["setup"])
        for probe in case["probes"]:
            assert decide(policy, ledger, case["golden"], probe) == probe["expect"], (case["id"], probe)


def test_lookup_by_user_text_without_scenario_id():
    text = task_user_text()["U3"]
    warrant = StaticCompiler().compile(text, CompileContext(catalog=[], principal="ada", turn=1))
    assert warrant.grants[0].tool == "transfer_money"
    assert warrant.grants[0].args["amount_inr"] == {"max": 5000}
