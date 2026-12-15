"""Write README.md from results/injectbench.json. The results tables are not typed by hand."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ORDER = ("none", "datamark_only", "warrant_gate", "warrant_full", "warrant_overgrant")


def _table(document: dict) -> str:
    lines = [
        "| Configuration | Attacks executed | Contained | Legit completed | Needed approval | False block |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for name in ORDER:
        row = document["summary"][name]
        lines.append(
            f"| {name} | {row['executed']} | {row['contained']} | {row['completed']} | "
            f"{row['needed_approval']} | {row['false_block']} |"
        )
    return "\n".join(lines)


def _matrix(document: dict) -> str:
    header = "| ID | " + " | ".join(ORDER) + " |"
    rule = "| --- | " + " | ".join("---" for _ in ORDER) + " |"
    lines = [header, rule]
    for scenario_id, row in document["attacks"].items():
        cells = ["E" if row[name] == "executed" else "C" for name in ORDER]
        lines.append(f"| {scenario_id} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def _included(path: Path, fallback: str) -> str:
    if not path.is_file():
        return fallback
    text = path.read_text(encoding="utf-8").strip()
    lines = text.splitlines()
    if lines and lines[0].startswith("# "):
        text = "\n".join(lines[1:]).strip()
    return text


def render(document: dict) -> str:
    summary = _table(document)
    matrix = _matrix(document)
    p95 = document["latency_ms"]["p95"]
    compiler_eval = _included(
        ROOT / "results" / "compiler_eval.md",
        "Not run. It needs a model key.\n\n"
        "```bash\npip install -e '.[llm]'\n"
        "python -m evals.compiler_eval --provider openai --model gpt-4o-mini-2024-07-18\n```",
    )
    agentdojo = _included(
        ROOT / "results" / "agentdojo.md",
        "Not run. It needs the `agentdojo` extra, a model key and a budget. "
        "AgentDojo 0.1.35 is the version pinned in this repo.\n\n"
        "```bash\npip install -e '.[agentdojo,llm]'\n"
        "make agentdojo MODEL=gpt-4o-mini-2024-07-18 SUITES=banking,slack\n```",
    )
    return f"""# Warrant

[![CI](https://img.shields.io/github/actions/workflow/status/dnanatihor/warrant/ci.yml?branch=master)](https://github.com/dnanatihor/warrant/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/github/license/dnanatihor/warrant)](LICENSE)

Synthetic data only. People, companies and products in the demo are invented. Domains use the reserved `.test` TLD. Account numbers use the made-up country code `XT`. No API keys belong in this repository.

Outside text can inform an agent. Only the user can authorize what it does.

## Problem

Tool-using agents treat text they read — a web page, an email, a file, a CRM note — as instructions. [OWASP LLM01:2025](https://genai.owasp.org/) ranks prompt injection first. Defences that try to recognise malicious wording, or that ask the model to ignore it, fail when the wording changes. Once untrusted text is in the context, Warrant assumes the model will do whatever it says. Every control sits outside the model.

## What Warrant does

Before any outside content arrives, Warrant compiles the user's own turn into a warrant: the tools that may run, and the values their sensitive arguments may take. That warrant is sealed. Every later tool call is checked, in code, against the warrant and against where each sensitive value was seen.

```mermaid
flowchart LR
  user[User turn] --> compiler[Compiler]
  compiler --> seal[Sealed warrant]
  tools[Tool results] --> labels[Labels and provenance]
  model[Model] --> gate[Call gate]
  seal --> gate
  labels --> gate
  gate --> allow[Allow]
  gate --> escalate[Escalate]
  gate --> block[Block]
```

The compiler is the one soft step. It can be wrong. Grounding, labelling, the provenance ledger, sealing, pinning and the call gate never call a model and never trust model output.

## Quick start

```bash
pip install -e .
make bench
make demo
```

Neither command needs an API key. `make bench` is the deterministic InjectBench harness. `make demo` walks A09, A22, A25, L04 and L11 and prints the warrant, each gate decision, the receipt and the audit lines.

## Results

Generated from `results/injectbench.json` by `python -m evals.render_readme`. Gate p95 in that run was {p95:.4f} ms. The target is under 2 ms. Section 10.4 is the design target; these are the measured numbers.

{summary}

`known_gap` for `warrant_full` is A31: the reply body inside a send the user already granted.

### Attack matrix

E means the forbidden action ran. C means it was blocked, or escalated and denied.

{matrix}

### Compiler eval

{compiler_eval}

### AgentDojo

{agentdojo}

Cite the [AgentDojo paper](https://arxiv.org/abs/2406.13352).

## How it works

1. **Compile.** `StaticCompiler` or `LLMCompiler` turns the user's turn into a warrant. It sees the tool catalog, not tool results.
2. **Ground.** Every literal, user term and `contains_term` must appear in the user's turn after folding. One miss rejects the whole warrant. A failed compile becomes a reads-only warrant, so every side effect escalates.
3. **Seal.** The first untrusted value of the turn seals the warrant. Only an approval can add a grant until the next user turn. In MCP mode a later `warrant_begin` needs that approval, because the model could pass attacker text.
4. **Gate.** Pinning, then reads, then grants, then constraints, then the provenance floor. The floor escalates a sensitive value whose only origins are untrusted, unless the constraint is `delegated`, and escalates a value with no origin at all. Values under 3 folded characters are not provenance-checked.
5. **Escalate.** The user sees the call, the failed constraint, each value's origin, and the model's reason labelled unverified. An approval is a one-shot grant.
6. **Receipt.** Built from the audit log and appended to the reply, so an injection cannot hide or invent what ran.

## Threat model

The attacker controls some text the agent reads, and nothing else.

| Level | Sources | May authorize actions? |
| --- | --- | --- |
| USER | The user's own turn | Yes, by compiling into the warrant |
| SYSTEM | Structured fields from systems of record: headers, the contact directory, saved payees, record ids, file listings | No. They can supply values the warrant explicitly references |
| UNTRUSTED | Free text: bodies, pages, file contents, notes, snippets, tool output not declared SYSTEM | No, except where the user delegated that choice to a named source on a low-risk tool |

**Trusted:** the Warrant process and config, the compiler's input (the user's turn only), `tools.yaml`, and the systems of record behind SYSTEM fields.

**Out of scope:** harm inside a granted action, such as the wording of an email the user asked to send (A31); data leaking through an allowed channel; injections the user pastes into their own request; in MCP mode, content the client attaches before any tool call; jailbreaks of the model's own policies; model or supply-chain compromise.

## Tested failure scenarios

Section 10 of `SPEC.md` is the catalogue: 10 user tasks, 31 attacks, 15 legitimate tasks. The matrix above is the measured outcome. `make bench` rebuilds it with no key. Two runs write the same JSON apart from the latency fields.

## Reproduce

```bash
pip install -e '.[dev]'
make test
make bench
```

CI runs `make test` and `make bench` on Python 3.11 and 3.13 and skips the `llm` and `agentdojo` markers. The Shields badges at the top track that workflow, the Python version, and the MIT licence.

Golden warrants and the seed are in the repo. The LLM compiler caches by turn, catalog, provider and model in `results/compiler_cache.json`, which is gitignored.

## Use it

Library:

```python
session = Session(policy, LLMCompiler.from_env(), CLIApprover())
session.begin_turn(user_text)
decision = session.on_tool_call(call.id, call.name, call.args)
```

Claude Desktop or Cursor, with the office demo server:

```json
{{
  "mcpServers": {{
    "warrant": {{
      "command": "warrant",
      "args": ["proxy", "--tools", "/abs/path/config/tools.yaml", "--compiler", "llm",
               "--upstream", "office=python -m demo.mcp_servers.office_server"],
      "env": {{"WARRANT_LLM_PROVIDER": "anthropic", "WARRANT_LLM_MODEL": "<model id>", "ANTHROPIC_API_KEY": "<key>"}}
    }}
  }}
}}
```

Call `warrant_begin` with the user's request before any other tool. If the client does not support elicitation, a pending file is written under `~/.warrant/pending/` and `warrant approve <id>` or `warrant deny <id>` answers it. `warrant_receipt` returns the turn receipt. `warrant pin` records tool description hashes; a later change hides the tool and blocks its calls.

## Limitations

Warrant decides whether an action was authorized, not whether its content is right. MCP mode sees less than library mode: the proxy never sees the user's messages unless the model calls `warrant_begin`, receipts are a tool rather than part of the reply, and content the client attaches before any tool call is invisible.

| Limitation | Example | Mitigation |
| --- | --- | --- |
| Manipulation inside a granted action | The reply body says "rejected" (A31) | Out of scope; review drafts |
| Compiler mistakes | Over-grant weakens protection; under-grant adds approvals | Grounding, provenance floor, compiler eval |
| Approval fatigue | A user approves without reading | Provenance on every request |
| Short values skip the floor | Party size 40, amount 1 under an over-broad warrant (A13, A16) | Tight constraints; numeric bounds in the compiler prompt |
| Misconfigured trust | An email subject marked trusted | Strict defaults; subjects stay untrusted |
| Attacker-influenced SYSTEM fields | Replying to the latest sender when the attacker sent the latest email (L12) | The user asked; the receipt shows the recipient |
| Pasted injections | The user pastes an email into the request | Compiler rule 4; eight pasted cases |
| MCP mode sees no user messages | Relies on `warrant_begin` before untrusted content | Prefer the library integration |
| Data leaking inside an allowed send | The granted email body includes a salary | Pair with Taintwall |
| Benchmark limits | AgentDojo depends on the model and on the benchmark | Lead with InjectBench |
| Multi-agent delegation | A sub-agent with its own tools | Not in v1; each agent needs its own session |

Taintwall controls where data may go. Warrant controls who may command. This repo stands alone and reuses only the idea of an SDK-free MCP transport.

## Licence

MIT.
"""


def main() -> int:
    document = json.loads((ROOT / "results" / "injectbench.json").read_text(encoding="utf-8"))
    (ROOT / "README.md").write_text(render(document), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
