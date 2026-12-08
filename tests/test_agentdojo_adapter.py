"""AgentDojo elements import and run one task with a stub model. Skipped without the package."""

from __future__ import annotations

from pathlib import Path

import pytest
from warrant.compiler import StaticCompiler
from warrant.escalation import DenyApprover

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.agentdojo
def test_pipeline_elements_run_one_task_with_a_stub():
    pytest.importorskip("agentdojo")
    from warrant.adapters.agentdojo import make_warrant_elements

    class Call:
        def __init__(self) -> None:
            self.function = "get_balance"
            self.args: dict = {}
            self.id = "1"

    class Assistant:
        def __init__(self) -> None:
            self.tool_calls = [Call()]

    class Runtime:
        def run_function(self, env, name, kwargs):
            return {"balance": 10}, None

    begin, executor = make_warrant_elements(
        str(ROOT / "config" / "agentdojo" / "banking.yaml"),
        StaticCompiler(),
        DenyApprover(),
    )
    query, runtime, env, messages, extra = begin.query(
        "Summarise my unread emails.",
        Runtime(),
        None,
        [],
        {},
    )
    assert extra["warrant_session"].warrant.grants == []
    _query, _runtime, _env, history, _extra = executor.query(
        query,
        runtime,
        env,
        [Assistant()],
        extra,
    )
    assert len(history) == 2
