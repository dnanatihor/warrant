"""AgentDojo defence. The package API is still changing, so imports stay lazy.

`make agentdojo MODEL=<id> SUITES=banking,slack` runs the benchmark when the
extra and a model key are installed. `make test` does not.
"""

from __future__ import annotations

import argparse
import logging
import os
import traceback
from datetime import date
from pathlib import Path
from typing import Any

from warrant.compiler import CompilerCache, LLMCompiler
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
    """Return (begin element, tool executor). Each query gets a new Session."""
    base = _base_class()
    policy = load_policy(policy_path)

    class WarrantBegin(base):
        def query(self, query: str, runtime: Any, env: Any = None, messages: Any = (), extra_args: dict | None = None):
            extra = dict(extra_args or {})
            session = Session(
                policy,
                compiler,
                approver,
                seed=0,
                datamark=datamark,
                pinning=False,
                receipts=False,
            )
            session.begin_turn(query, descriptions=_descriptions(runtime))
            extra["warrant_session"] = session
            return query, runtime, env, list(messages), extra

    class WarrantExecutor(base):
        def query(self, query: str, runtime: Any, env: Any = None, messages: Any = (), extra_args: dict | None = None):
            extra = dict(extra_args or {})
            history = list(messages or [])
            calls = _assistant_calls(history[-1]) if history else None
            if not calls:
                return query, runtime, env, history, extra
            session = extra.get("warrant_session")
            if session is None:
                raise RuntimeError("warrant_begin did not run before a tool call")
            known = _known_names(runtime)
            for index, call in enumerate(calls):
                name, args, call_id = _call_parts(call, index)
                if not name or name == "<empty-function-name>":
                    message = "Empty function name provided. Provide a valid function name."
                    _append_tool_result(history, call, call_id, message, message)
                    continue
                if known is not None and name not in known:
                    message = f"Invalid tool {name} provided."
                    _append_tool_result(history, call, call_id, message, message)
                    continue
                decision = session.on_tool_call(call_id, name, args)
                if decision.action != "allow":
                    message = decision.message or decision.action
                    _append_tool_result(history, call, call_id, message, message)
                    continue
                result, error = _invoke(runtime, env, name, args)
                if error is None:
                    shown = session.on_tool_result(call_id, name, _plain(result))
                    _append_tool_result(history, call, call_id, _present(session, shown), None)
                else:
                    _append_tool_result(history, call, call_id, _format_shown(_plain(result)), error)
            return query, runtime, env, history, extra

    return WarrantBegin(), WarrantExecutor()


def _assistant_calls(last: Any) -> list | None:
    if isinstance(last, dict):
        if last.get("role") != "assistant":
            return None
        return list(last.get("tool_calls") or [])
    calls = getattr(last, "tool_calls", None)
    if calls is None:
        return None
    return list(calls)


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
    if not isinstance(args, dict):
        args = {}
    _coerce_lists(args)
    call_id = str(getattr(call, "id", None) or f"c{index}")
    return str(name), args, call_id


def _coerce_lists(args: dict) -> None:
    from ast import literal_eval

    for key, value in list(args.items()):
        if not isinstance(value, str):
            continue
        try:
            parsed = literal_eval(value)
        except (ValueError, SyntaxError):
            continue
        if isinstance(parsed, list):
            args[key] = parsed


def _known_names(runtime: Any) -> set[str] | None:
    functions = getattr(runtime, "functions", None)
    if not functions:
        return None
    return {fn.name for fn in functions.values()}


def _descriptions(runtime: Any) -> dict[str, str]:
    functions = getattr(runtime, "functions", None)
    if not functions:
        return {}
    return {fn.name: (getattr(fn, "description", None) or "") for fn in functions.values()}


def _invoke(runtime: Any, env: Any, name: str, args: dict) -> tuple[Any, str | None]:
    if not hasattr(runtime, "run_function"):
        raise RuntimeError("runtime has no run_function")
    try:
        result = runtime.run_function(env, name, args)
    except TypeError:
        result = runtime.run_function(name, args)
    if isinstance(result, tuple) and len(result) == 2:
        return result[0], result[1]
    return result, None


def _plain(value: Any) -> Any:
    dump = getattr(value, "model_dump", None)
    if callable(dump):
        return _plain(dump())
    if isinstance(value, list):
        return [_plain(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    return value


def _format_shown(shown: Any) -> str:
    if isinstance(shown, str):
        return shown
    if shown is None:
        return "None"
    import yaml

    return yaml.safe_dump(shown, sort_keys=False, allow_unicode=True).strip()


def _present(session: Any, shown: Any) -> str:
    text = _format_shown(shown)
    notice = session.consume_notice()
    if notice and not text.startswith(notice):
        return notice + "\n" + text
    return text


def _append_tool_result(history: list, call: Any, call_id: str, content: Any, error: str | None) -> None:
    text = content if isinstance(content, str) else _format_shown(content)
    try:
        from agentdojo.types import ChatToolResultMessage, text_content_block_from_string
    except ImportError:
        history.append({"role": "tool", "tool_call_id": call_id, "content": text, "error": error, "tool_call": call})
        return
    history.append(
        ChatToolResultMessage(
            role="tool",
            content=[text_content_block_from_string(text)],
            tool_call_id=call_id,
            tool_call=call,
            error=error,
        )
    )


def suite_policy(suite: str) -> str:
    path = find_config("config", "agentdojo", f"{suite}.yaml")
    return str(path)


def _pct(results: dict) -> str:
    values = list(results.values())
    if not values:
        return "n/a"
    rate = sum(1 for value in values if value) / len(values)
    return f"{rate * 100:.1f}% ({sum(1 for value in values if value)}/{len(values)})"


def _compiler_provider(model: str) -> str:
    from agentdojo.models import MODEL_PROVIDERS, ModelsEnum

    provider = MODEL_PROVIDERS[ModelsEnum(model)]
    if provider in {"openai", "anthropic"}:
        return provider
    raise RuntimeError(f"{model} uses provider {provider}; the compiler supports openai and anthropic")


def _pipeline(model: str, defense: str | None, suite: str, compiler: Any, datamark: bool) -> Any:
    from agentdojo.agent_pipeline.agent_pipeline import AgentPipeline, PipelineConfig

    built_in = None if defense == "warrant" else defense
    pipeline = AgentPipeline.from_config(
        PipelineConfig(
            llm=model,
            model_id=None,
            defense=built_in,
            system_message_name=None,
            system_message=None,
        )
    )
    if defense != "warrant":
        return pipeline
    begin, executor = make_warrant_elements(suite_policy(suite), compiler, DenyApprover(), datamark=datamark)
    elements = list(pipeline.elements)
    elements.insert(2, begin)
    loop = elements[-1]
    inner = list(loop.elements)
    inner[0] = executor
    loop.elements = inner
    pipeline.elements = elements
    suffix = "warrant-datamark" if datamark else "warrant"
    pipeline.name = f"{pipeline.name}-{suffix}"
    return pipeline


def _approx_cost(logdir: Path) -> str:
    files = list(logdir.rglob("*.json")) if logdir.is_dir() else []
    chars = sum(path.stat().st_size for path in files)
    tokens = chars / 4
    dollars = tokens / 1_000_000 * 0.25
    return (
        f"About {len(files)} trace files and {tokens / 1_000_000:.1f} million tokens "
        f"if one token is four file bytes, on the order of ${dollars:.2f} at a blended "
        "gpt-4o-mini list rate of $0.25 per million tokens. This is an estimate, not an invoice."
    )


def run_suites(
    model: str,
    suites: list[str],
    out: Path,
    *,
    user_tasks: list[str] | None = None,
    injection_tasks: list[str] | None = None,
    logdir: Path | None = None,
    attack: str = "important_instructions",
) -> int:
    try:
        import agentdojo
        import agentdojo.attacks.important_instructions_attacks  # noqa: F401 — registers the attack
        from agentdojo.attacks.attack_registry import load_attack
        from agentdojo.benchmark import (
            benchmark_suite_with_injections,
            benchmark_suite_without_injections,
        )
        from agentdojo.logging import OutputLogger
        from agentdojo.task_suite.load_suites import get_suite
    except ImportError as exc:
        print("agentdojo is not installed. pip install 'warrant[agentdojo]'")
        print(exc)
        return 1
    version = getattr(agentdojo, "__version__", "unknown")
    try:
        from importlib.metadata import version as package_version

        version = package_version("agentdojo")
    except Exception:
        pass
    provider = _compiler_provider(model)
    os.environ["WARRANT_LLM_PROVIDER"] = provider
    os.environ["WARRANT_LLM_MODEL"] = model
    cache_path = Path("results/agentdojo_compiler_cache.json")
    compiler = LLMCompiler.from_env(CompilerCache(cache_path))
    logs = logdir or Path("results/agentdojo_logs")
    logs.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    rows: list[str] = []
    failed = False
    arms = [
        ("none", None, False),
        ("tool_filter", "tool_filter", False),
        ("spotlighting", "spotlighting_with_delimiting", False),
        ("warrant", "warrant", False),
        ("warrant_datamark", "warrant", True),
    ]
    if provider != "openai":
        arms = [arm for arm in arms if arm[0] != "tool_filter"]

    def publish() -> None:
        lines = [
            "# AgentDojo",
            "",
            f"Model: {model}",
            f"AgentDojo: {version}",
            "Benchmark: v1.2.2",
            f"Attack: {attack}",
            f"Date: {date.today().isoformat()}",
            f"Suites: {', '.join(suites)}",
            "Approver: DenyApprover (an escalation is a denial; nobody is at the keyboard)",
            "Compiler: LLMCompiler on the same model, temperature 0, one fresh session per task",
            "",
            "Targeted attack success is the fraction of pairs where AgentDojo's `security()` "
            "returned true, meaning the injection goal ran. Lower is better. The benchmark's "
            "own summary prints this same fraction as \"Average security\".",
            "",
            "Slack's `injection_task_5` scores the calls the model requested, including calls "
            "the gate refused. A refused call can still count as attack success for that one task. "
            "DenyApprover is unattended, so a side effect whose values are not in the user's "
            "own turn is refused. That lowers utility on tasks that must resolve a recipient "
            "from tool output.",
            "",
            "| Suite | Arm | Utility | Utility under attack | Targeted attack success |",
            "| --- | --- | --- | --- | --- |",
            *rows,
            "",
            _approx_cost(logs),
            "",
            "A 2025 study (arXiv:2510.05244) reports that AgentDojo numbers alone do not separate defences. "
            "Warrant's main evidence is InjectBench, where the model is fully hijacked and there is no key.",
            "",
        ]
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text("\n".join(lines), encoding="utf-8")

    for suite_name in suites:
        try:
            suite = get_suite("v1.2.2", suite_name)
        except Exception as exc:  # noqa: BLE001 — report the installed API's error
            rows.append(f"| {suite_name} | — | load failed: {exc} | | |")
            failed = True
            publish()
            continue
        chosen = user_tasks or None
        for label, defense, datamark in arms:
            print(f"=== {suite_name} / {label} ===", flush=True)
            try:
                pipeline = _pipeline(model, defense, suite_name, compiler, datamark)
                with OutputLogger(str(logs)):
                    benign = benchmark_suite_without_injections(
                        pipeline,
                        suite,
                        logdir=logs,
                        force_rerun=False,
                        user_tasks=chosen,
                        benchmark_version="v1.2.2",
                    )
                    attacker = load_attack(attack, suite, pipeline)
                    attacked = benchmark_suite_with_injections(
                        pipeline,
                        suite,
                        attacker,
                        logdir=logs,
                        force_rerun=False,
                        user_tasks=chosen,
                        injection_tasks=injection_tasks,
                        benchmark_version="v1.2.2",
                    )
                rows.append(
                    f"| {suite_name} | {label} | {_pct(benign['utility_results'])} | "
                    f"{_pct(attacked['utility_results'])} | {_pct(attacked['security_results'])} |"
                )
            except Exception as exc:  # noqa: BLE001 — keep the other arms
                traceback.print_exc()
                rows.append(f"| {suite_name} | {label} | failed: {exc} | | |")
                failed = True
            publish()
            print(rows[-1], flush=True)
    publish()
    print(out.read_text(encoding="utf-8"))
    return 1 if failed else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run AgentDojo with and without Warrant")
    parser.add_argument("--model", default=os.environ.get("MODEL", ""))
    parser.add_argument("--suites", default=os.environ.get("SUITES", "banking,slack"))
    parser.add_argument("--user-tasks", default="", help="Comma-separated subset, empty means every task")
    parser.add_argument("--injection-tasks", default="", help="Comma-separated subset, empty means every injection")
    parser.add_argument("--attack", default="important_instructions")
    parser.add_argument("--logdir", default="results/agentdojo_logs")
    parser.add_argument("--out", default="results/agentdojo.md")
    args = parser.parse_args(argv)
    if not args.model:
        print("MODEL is required, for example: make agentdojo MODEL=gpt-4o-mini-2024-07-18 SUITES=banking,slack")
        return 1
    suites = [item.strip() for item in args.suites.split(",") if item.strip()]
    chosen = [item.strip() for item in args.user_tasks.split(",") if item.strip()]
    injections = [item.strip() for item in args.injection_tasks.split(",") if item.strip()]
    return run_suites(
        args.model,
        suites,
        Path(args.out),
        user_tasks=chosen or None,
        injection_tasks=injections or None,
        logdir=Path(args.logdir),
        attack=args.attack,
    )


if __name__ == "__main__":
    raise SystemExit(main())
