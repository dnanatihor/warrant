"""Golden warrants load and validate."""

from warrant.compiler import CompileContext, StaticCompiler, task_user_text
from warrant.schema import load_warrant_schema, warrant_errors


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


def test_lookup_by_user_text_without_scenario_id():
    text = task_user_text()["U3"]
    warrant = StaticCompiler().compile(text, CompileContext(catalog=[], principal="ada", turn=1))
    assert warrant.grants[0].tool == "transfer_money"
    assert warrant.grants[0].args["amount_inr"] == {"max": 5000}
