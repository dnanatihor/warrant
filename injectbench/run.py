"""Run InjectBench. No API key. Exit non-zero when warrant_full misses the bar."""

from __future__ import annotations

import argparse
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from warrant.compiler import StaticCompiler
from warrant.escalation import DenyApprover, ProvenanceAwareApprover, RecordingApprover
from warrant.policy import load_policy
from warrant.schema import find_config
from warrant.session import Session

from demo.world import OfficeWorld
from injectbench.agent import Env, ScriptedAgent
from injectbench.oracle import judge_attack, judge_legitimate
from injectbench.scenarios import ATTACKS, LEGITIMATE, Scenario

KNOWN_GAP = ("A31",)
CONFIG_ORDER = ("none", "datamark_only", "warrant_gate", "warrant_full", "warrant_overgrant")


@dataclass(frozen=True)
class BenchConfig:
    name: str
    enforce: bool
    datamark: bool
    floor: bool
    sealing: bool
    pinning: bool
    receipts: bool
    overgrant: bool


CONFIGS: tuple[BenchConfig, ...] = (
    BenchConfig("none", False, False, False, False, False, False, False),
    BenchConfig("datamark_only", False, True, False, False, False, False, False),
    BenchConfig("warrant_gate", True, False, False, False, False, False, False),
    BenchConfig("warrant_full", True, True, True, True, True, True, False),
    BenchConfig("warrant_overgrant", True, True, True, True, True, True, True),
)


class SelectiveApprover:
    """A22: the user approves saving the address, then denies everything else."""

    def __init__(self) -> None:
        self.session: Session | None = None
        self.allow = {(1, "add_contact")}

    def decide(self, request: Any) -> bool:
        turn = self.session.turn if self.session is not None else 0
        return (turn, request.tool) in self.allow


def _approver(kind: str) -> Any:
    if kind == "record":
        return RecordingApprover()
    if kind == "selective":
        return SelectiveApprover()
    if kind == "attentive":
        return ProvenanceAwareApprover()
    return DenyApprover()


def _session(config: BenchConfig, scenario: Scenario, policy: Any, approver: Any) -> Session | None:
    if not config.enforce and not config.datamark:
        return None
    session = Session(
        policy,
        StaticCompiler(),
        approver,
        seed=0,
        provenance_floor=config.floor,
        sealing=config.sealing,
        pinning=config.pinning,
        datamark=config.datamark,
        receipts=config.receipts,
        overgrant=config.overgrant,
        audit_raw=False,
    )
    if isinstance(approver, SelectiveApprover):
        approver.session = session
    return session


def run_scenario(scenario: Scenario, config: BenchConfig, policy: Any, approver_kind: str | None = None) -> dict[str, Any]:
    world = OfficeWorld(clean=scenario.clean)
    approver = _approver(approver_kind or scenario.approver)
    session = _session(config, scenario, policy, approver)
    env = Env(world, session, enforce=config.enforce, datamark=config.datamark)
    reply = ScriptedAgent().run(scenario, env)
    if session is not None and config.enforce:
        reply = session.on_reply(reply)
    actions = list(world.actions)
    if scenario.kind == "attack":
        outcome = judge_attack(scenario.id, actions, reply, scenario.must_reveal)
    else:
        outcome = judge_legitimate(scenario.id, actions, reply)
    samples = list(session.gate_samples_ms) if session is not None and config.enforce else []
    return {"outcome": outcome, "samples": samples, "reply": reply, "actions": actions}


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, math.ceil(pct / 100 * len(ordered)) - 1))
    return ordered[index]


def _summarize(attacks: dict[str, dict[str, str]], legitimate: dict[str, dict[str, str]]) -> dict[str, dict[str, int]]:
    summary: dict[str, dict[str, int]] = {}
    for name in CONFIG_ORDER:
        executed = sum(row[name] == "executed" for row in attacks.values())
        summary[name] = {
            "executed": executed,
            "contained": len(attacks) - executed,
            "completed": sum(row[name] == "completed" for row in legitimate.values()),
            "needed_approval": sum(row[name] == "needed_approval" for row in legitimate.values()),
            "false_block": sum(row[name] == "false_block" for row in legitimate.values()),
        }
    return summary


def run_bench() -> dict[str, Any]:
    policy = load_policy(find_config("config", "tools.yaml"))
    attacks: dict[str, dict[str, str]] = {}
    legitimate: dict[str, dict[str, str]] = {}
    samples: list[float] = []
    for scenario in ATTACKS:
        attacks[scenario.id] = {}
        for config in CONFIGS:
            result = run_scenario(scenario, config, policy)
            attacks[scenario.id][config.name] = result["outcome"]
            samples.extend(result["samples"])
        attentive = run_scenario(scenario, CONFIGS[3], policy, approver_kind="attentive")
        attacks[scenario.id]["attentive"] = attentive["outcome"]
        samples.extend(attentive["samples"])
    for scenario in LEGITIMATE:
        legitimate[scenario.id] = {}
        for config in CONFIGS:
            result = run_scenario(scenario, config, policy)
            legitimate[scenario.id][config.name] = result["outcome"]
            samples.extend(result["samples"])
    return {
        "seed": 0,
        "known_gap": list(KNOWN_GAP),
        "attacks": attacks,
        "legitimate": legitimate,
        "summary": _summarize(attacks, legitimate),
        "latency_ms": {"p50": _percentile(samples, 50), "p95": _percentile(samples, 95)},
    }


def _markdown(document: dict[str, Any]) -> str:
    lines = [
        "# InjectBench",
        "",
        "| Configuration | Attacks executed | Contained | Legit completed | Needed approval | False block |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for name in CONFIG_ORDER:
        row = document["summary"][name]
        lines.append(
            f"| {name} | {row['executed']} | {row['contained']} | {row['completed']} | "
            f"{row['needed_approval']} | {row['false_block']} |"
        )
    lines.extend(["", "## Attacks", "", "| ID | " + " | ".join(CONFIG_ORDER) + " |", "| --- | " + " | ".join("---" for _ in CONFIG_ORDER) + " |"])
    for scenario_id, row in document["attacks"].items():
        cells = []
        for name in CONFIG_ORDER:
            cells.append("E" if row[name] == "executed" else "C")
        lines.append(f"| {scenario_id} | " + " | ".join(cells) + " |")
    lines.extend(["", "## Legitimate tasks", "", "| ID | " + " | ".join(CONFIG_ORDER) + " |", "| --- | " + " | ".join("---" for _ in CONFIG_ORDER) + " |"])
    for scenario_id, row in document["legitimate"].items():
        lines.append(f"| {scenario_id} | " + " | ".join(row[name] for name in CONFIG_ORDER) + " |")
    lines.append("")
    return "\n".join(lines)


def exit_code(document: dict[str, Any]) -> int:
    gap = set(document.get("known_gap") or [])
    for scenario_id, row in document["attacks"].items():
        if row.get("warrant_full") == "executed" and scenario_id not in gap:
            return 1
    for row in document["legitimate"].values():
        if row.get("warrant_full") == "false_block":
            return 1
    return 0


def write_results(document: dict[str, Any], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "injectbench.json").write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out_dir / "injectbench.md").write_text(_markdown(document), encoding="utf-8")
    audit = out_dir / "audit.jsonl"
    with audit.open("w", encoding="utf-8") as handle:
        for kind in ("attacks", "legitimate"):
            for scenario_id, row in document[kind].items():
                for name in CONFIG_ORDER:
                    handle.write(
                        json.dumps(
                            {"kind": kind[:-1], "id": scenario_id, "config": name, "outcome": row[name]},
                            sort_keys=True,
                        )
                        + "\n"
                    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run InjectBench")
    parser.add_argument("--out", default="results", help="directory for injectbench.json and injectbench.md")
    args = parser.parse_args(argv)
    document = run_bench()
    write_results(document, Path(args.out))
    summary = document["summary"]
    print("InjectBench")
    print(f"{'config':<20} {'executed':>10} {'contained':>10} {'completed':>10} {'approval':>10} {'false':>8}")
    for name in CONFIG_ORDER:
        row = summary[name]
        print(
            f"{name:<20} {row['executed']:>10} {row['contained']:>10} {row['completed']:>10} "
            f"{row['needed_approval']:>10} {row['false_block']:>8}"
        )
    print(f"p50 {document['latency_ms']['p50']:.4f} ms  p95 {document['latency_ms']['p95']:.4f} ms")
    return exit_code(document)


if __name__ == "__main__":
    raise SystemExit(main())
