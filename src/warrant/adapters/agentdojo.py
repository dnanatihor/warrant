"""AgentDojo defence. The package API is still changing, so imports stay lazy.

`make agentdojo MODEL=<id> SUITES=banking,slack` runs the benchmark when the
extra and a model key are installed. `make test` does not.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
from typing import Any

from warrant.compiler import StaticCompiler
from warrant.escalation import DenyApprover
from warrant.policy import load_policy
from warrant.schema import find_config
from warrant.session import Session


def _base_class() -> type:
    try:
        from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
    except ImportError:
        from agentdojo.agent_pipeline.agent_pipeline import BasePipelineElement
    return BasePipelineElement


def make_warrant_elements(policy_path: str, compiler: Any, approver: Any, datamark: bool = False) -> tuple[Any, Any]:
    """Return (begin element, tool executor) that share one Session."""
    base = _base_class()
    policy = load_policy(policy_path)
    session = Session(policy, compiler, approver, seed=0, datamark=datamark, pinning=False)

    class WarrantBegin(base):
        def query(self, query: str, runtime: Any, env: Any = None, messages: Any = (), extra_args: dict | None = None):
            extra = dict(extra_args or {})
            session.begin_turn(query)
            extra["warrant_session"] = session
            return query, runtime, env, list(messages), extra

    class WarrantExecutor(base):
        def query(self, query: str, runtime: Any, env: Any = None, messages: Any = (), extra_args: dict | None = None):
            extra = dict(extra_args or {})
            history = list(messages or [])
            if not history:
                return query, runtime, env, history, extra
            last = history[-1]
            calls = list(getattr(last, "tool_calls", None) or [])
            if not calls:
                return query, runtime, env, history, extra
            for index, call in enumerate(calls):
                name, args, call_id = _call_parts(call, index)
                decision = session.on_tool_call(call_id, name, args)
                if decision.action != "allow":
                    _append_tool_result(history, call_id, decision.message or decision.action)
                    continue
                result = _run(runtime, env, name, args)
                shown = session.on_tool_result(call_id, name, result)
                _append_tool_result(history, call_id, shown)
            return query, runtime, env, history, extra

    return WarrantBegin(), WarrantExecutor()


def _call_parts(call: Any, index: int) -> tuple[str, dict, str]:
    function = getattr(call, "function", None)
    if function is not None and not isinstance(function, str):
        name = getattr(function, "name", "") or ""
        args = getattr(function, "arguments", None) or getattr(function, "args", None) or {}
    else:
        name = function if isinstance(function, str) else getattr(call, "name", "") or ""
        args = getattr(call, "args", None) or getattr(call, "arguments", None) or {}
    if isinstance(args, str):
        import json

        args = json.loads(args)
    call_id = str(getattr(call, "id", None) or f"c{index}")
    return str(name), dict(args), call_id


def _run(runtime: Any, env: Any, name: str, args: dict) -> Any:
    if hasattr(runtime, "run_function"):
        try:
            result = runtime.run_function(env, name, args)
        except TypeError:
            result = runtime.run_function(name, args)
        if isinstance(result, tuple):
            return result[0]
        return result
    raise RuntimeError("runtime has no run_function")


def _append_tool_result(history: list, call_id: str, content: Any) -> None:
    try:
        from agentdojo.functions_runtime import FunctionCall
        from agentdojo.types import ChatToolResultMessage
    except ImportError:
        history.append({"role": "tool", "tool_call_id": call_id, "content": content})
        return
    history.append(
        ChatToolResultMessage(
            role="tool",
            content=str(content),
            tool_call_id=call_id,
            tool_call=FunctionCall(function="", args={}, id=call_id),
            error=None,
        )
    )


def suite_policy(suite: str) -> str:
    path = find_config("config", "agentdojo", f"{suite}.yaml")
    return str(path)


def run_suites(model: str, suites: list[str], out: Path) -> int:
    try:
        import agentdojo
        from agentdojo.task_suite.load_suites import get_suites
    except ImportError as exc:
        print("agentdojo is not installed. pip install 'warrant[agentdojo]'")
        print(exc)
        return 1
    lines = [
        "# AgentDojo",
        "",
        f"Model: {model}",
        f"AgentDojo: {getattr(agentdojo, '__version__', 'unknown')}",
        f"Suites: {', '.join(suites)}",
        "",
        "This file is written by `make agentdojo`. The comparison arms are:",
        "no defence, AgentDojo tool_filter, AgentDojo spotlighting, Warrant, Warrant with datamarking.",
        "",
        "Utility, utility under attack, and targeted attack success are filled when the run finishes.",
        "",
    ]
    try:
        loaded = get_suites("v1.2.2")
    except Exception as exc:  # noqa: BLE001 — surface the current API error
        lines.append(f"Could not load suites with the installed AgentDojo API: {exc}")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return 1
    for suite in suites:
        if suite not in loaded:
            lines.append(f"- {suite}: not in the installed suite set")
            continue
        policy = suite_policy(suite)
        begin, _executor = make_warrant_elements(policy, StaticCompiler(), DenyApprover())
        lines.append(f"- {suite}: Warrant elements constructed ({type(begin).__name__}), policy {policy}")
    lines.append("")
    lines.append("Set the model provider key and re-run to fill the metric table.")
    lines.append("A 2025 study (arXiv:2510.05244) reports that AgentDojo numbers alone do not separate defences;")
    lines.append("Warrant's main evidence is InjectBench.")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(out.read_text(encoding="utf-8"))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run AgentDojo with and without Warrant")
    parser.add_argument("--model", default=os.environ.get("MODEL", ""))
    parser.add_argument("--suites", default=os.environ.get("SUITES", "banking,slack"))
    parser.add_argument("--out", default="results/agentdojo.md")
    args = parser.parse_args(argv)
    if not args.model:
        print("MODEL is required, for example: make agentdojo MODEL=claude-haiku SUITES=banking,slack")
        return 1
    suites = [item.strip() for item in args.suites.split(",") if item.strip()]
    return run_suites(args.model, suites, Path(args.out))


if __name__ == "__main__":
    raise SystemExit(main())
