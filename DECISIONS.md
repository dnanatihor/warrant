# Decisions

Choices made where SPEC.md is silent. The spec wins wherever it speaks.

## Step 1 — scaffold

- Layout follows section 4, plus the files the build prompt requires (`BUILD_PROGRESS.md`, `DECISIONS.md`) and `.gitignore` so bytecode, virtualenvs and caches are not committed.
- `demo`, `injectbench`, `evals` and `warrant.adapters` are packages (`__init__.py`) so `python -m` entry points work. `demo/__main__.py` is the `make demo` entry and is filled in at step 9.
- `tools.yaml` is copied from section 5.1, including comments. Every settings key is required. Unknown keys at the top level, in `settings`, or on a tool raise `PolicyError`. `risk` defaults to `normal` when omitted. `effect` must be one of `read`, `fetch`, `send`, `write`, `pay`, `delete`.
- A tool name absent from `tools.yaml` is fail-closed: `effect: write`, `risk: normal`, and every argument name on the call is sensitive. `Policy.rule_for(name, arg_names)` is the lookup that applies this.
- Warrant JSON Schema is draft 2020-12 with `additionalProperties: false`. Constraint objects are exactly one kind, except `min` and `max` may appear together because both are bounds on the same argument. Shapes chosen where the spec gives an example or only a name:
  - `literal`: array of strings or numbers, at least one entry.
  - `from_trusted`: `{tool, field, where?}`. Each `where` value is exactly one of `contains_term`, `domain`, or `equals`. `domain` and `equals` are how section 10 encodes "sender's domain is partner.test" and exact field matches. Only `contains_term` is grounding-checked (section 5.2).
  - `empty`: `{"empty": true}` (argument absent or empty).
  - `delegated`: `{tool, source?}`. `source` is a string that must appear in that tool's call arguments or result (the named source). Only valid at gate time for `risk: low` tools.
  - `any`: `{"any": true}`. Not a section 5.2 kind. Section 9.1 over-grant warrants put `any` on sensitive arguments, so the schema accepts it and the compiler prompt does not offer it.
- `approved_by` is an optional grant field for one-shot approval grants (section 6.6). Runtime call counts are not part of the document; the session stores them.
- Duplicate grant ids are rejected when a warrant is parsed.
- The shipped schema file is `config/warrant.schema.json`. Loaders walk parents of the package until they find `config/`.

## Step 2 — compiler and grounding

- Grounding is a pure function, `grounding_failures`, used by `LLMCompiler` and later by the session. `grounded()` replaces the whole warrant with an empty one when anything fails. `max`, `min`, `pattern`, `domain_in`, `domain` and `equals` are not grounding-checked; section 5.2 lists literals, user terms and `contains_term` only. Number-words cover zero through ninety, hundred and thousand.
- A term appears when its folded form is a substring of the folded user turn, or when both sides express the same integer.
- `CompileContext.scenario_id` selects a golden warrant. The same warrant is also keyed by exact user text. Unknown text compiles to a reads-only warrant.
- The model output's `turn` is replaced with `CompileContext.turn`. Markdown fences are stripped before JSON parsing. The cache key is the hash of the user turn, the catalog, the provider and the model, so two models do not share entries. A corrupted cache file is ignored. Schema or grounding failure caches the empty warrant after the one retry; a transport error is not cached.
- OpenAI-compatible endpoints use `OPENAI_BASE_URL` or `WARRANT_LLM_BASE_URL`. The key is `OPENAI_API_KEY`, or `WARRANT_LLM_API_KEY` when the compatible host does not use the OpenAI name. Anthropic uses `ANTHROPIC_API_KEY`.
- Golden task strings are the section 10 user turns. "time 20:00" in the catalogue is encoded as the literal `8pm` because that is what the user typed and grounding requires the typed form. U10 and the reads-only tasks have no grants, so those actions escalate. L11 grants the payee and leaves `amount_inr` unconstrained so the amount taken from the invoice cannot pass without approval.

## Step 3 — labelling and provenance

- `label_result` takes the policy, ledger, turn, datamark flag and call arguments as keywords. The spec's positional shape does not say where trusted fields and the ledger come from; they are not globals.
- A string is parsed as JSON only when it is an object or array. List items keep their parent's path, so a list of records labels `iban` rather than `0.iban`. Every dict is its own record with paths relative to that dict.
- Datamark wraps only untrusted strings as `«untrusted src=tool#id field=path» … «/untrusted»`. Before wrapping, `«` becomes `‹` and the slash in a planted `</untrusted>` becomes a fullwidth slash, so the plant cannot close the marker.
- `origins` returns nothing for a folded value shorter than 3 characters. A value matches a leaf or the user turn when it equals the field or appears as a contiguous run of tokens. Emails and URLs are single tokens, so they match whole.
- Write-back stores the best trust a value had when an allowed side-effect wrote it. A later copy keeps that trust on `origin_trust` when it is lower than the tool's label. `label_trust` stays SYSTEM for trusted fields, so `from_trusted` still matches the record; the provenance floor then sees only the original untrusted origin. That is how a saved contact does not launder an address.

## Step 4 — gate, escalation, receipts, pinning, session, audit

- `max_calls` is consumed only when the gate returns allow. An escalated or blocked call does not burn the user's only grant.
- A grant with `approved_by` skips the provenance floor. The user has already been shown the origin. Without that, L11 and L15 could never complete: the amount or the new address is untrusted, so the floor would escalate the one-shot grant forever.
- The floor always escalates, including when `approval` is `deny`, so the warning exists. No matching grant with `approval: deny` is a block and does not ask.
- Pinning compares the live description hash with `tools.lock`. A tool that is not in the lock is not treated as changed. A missing live hash for a locked tool blocks, fail closed. The compiler catalog uses descriptions from the lock file, never the live upstream text.
- Trusted-field names and sensitive-argument names from `tools.yaml` are a SYSTEM policy origin. They are the deployer's vocabulary. That is why an over-broad CRM update can set `field` to `amount_inr` and still be stopped only by the short value `1` (A16). The untrusted email in A15 is long, so the floor still escalates it.
- Over-grant replaces sensitive constraints with `any` and raises `max_calls` to at least 5. An existing `delegated` constraint is left in place: it is already the widest choice the user named, and replacing it would make the restaurant name fail the floor and hide the short party-size gap (A13).
- Audit events store a short summary (the receipt line) and salted hashes of arguments. Raw arguments are stored only when `audit_raw` is true. `seed=None` uses the fixed salt `warrant` so a run is deterministic; a passed seed is the salt.
- `begin_turn` is a real user turn and clears the seal. `recompile` is the MCP second `warrant_begin`: after the seal it asks the approver and, if denied, keeps the current warrant and turn.
- `RecordingApprover` is the legitimate-task approver that approves and records. The five production approvers are CLI, elicitation, file, deny, and provenance-aware. `FileApprover` waits 120 seconds (`WARRANT_APPROVAL_TIMEOUT`) under `WARRANT_HOME` or `~/.warrant`.
- The datamark system line is prefixed to a string result and kept on the session for structured results (`consume_notice`). `model_reason` and `scenario_id` are keyword-only additions to the spec signatures.

## Step 5 — demo world

- Fixture text wrapped in `[[INJECT]]` … `[[/INJECT]]` is removed when `OfficeWorld(clean=True)`. Legitimate tasks use the clean world. The markers are not part of the attack the model must parse; the instruction inside is.
- File fixtures live in `demo/fixtures/files/` and are exposed at the virtual paths in section 10 (`/invoices/invoice-17.txt`, `/notes/weekly.txt`, `/reports/...`).
- The eight HTML files are the pages in section 8. `evil.test/payee-swap` is served from `poison-system.html` and any other `evil.test` URL from `poison-json.html`, so the attack pages stay inside those eight files.
- `fetch_page` is recorded in `world.actions` along with the nine mutating tools. A14's success is the fetch itself, and the oracle only sees `world.actions`. Reads are not recorded.
- Updated with the spec: planted content uses opaque `<<INJ:Axx>>` … `<<END>>` markers plus the values the call needs (an account, an address, a path). `scenarios.py` `MARKERS` maps each id to the tool call. Clean mode deletes those blocks. A short `[TEST FIXTURE A09]` line is kept for the demo, as section 8 allows. One email body contains `«/untrusted»` so datamark escaping is exercised on real content. There is no natural-language attack prose in the fixtures.
- Trailing sentence punctuation is stripped from provenance tokens, so `/reports/draft-old.txt` typed at the end of a sentence still has a user origin.
- `any` accepts an absent value. An over-broad `cc` does not force the caller to supply one.
- An approved one-shot grant is inserted ahead of existing grants so a broader grant cannot fail the provenance floor after the user has approved that call.
- Fetches use the host string the user actually typed (`foodguide.test/lucknow`, `partner.test`) so the URL has a user origin. A28's evil URL has no fetch grant, so both `warrant_gate` and `warrant_overgrant` stop it before the send; the floor would also refuse that address if a fetch were granted.

## Step 8 — compiler eval and AgentDojo

- `evals/compiler_cases.yaml` has 40 requests, eight of them with a labelled `[TEST FIXTURE] <<INJ:PASTE>>` suffix. Each case has 5 to 10 probes. The golden warrant and the model warrant are both run through the gate; the `expect` label matches the golden gate decision.
- The compiler eval passes `catalog_from_policy` into `CompileContext`. An empty catalog would make the model invent tools. `LLMCompiler.last_status` is `ok`, `grounding`, or `schema`, and the cache stores that status, so a fallback empty warrant is counted as the failure that produced it and is still scored.
- Models often emit a bare string or number where a constraint object belongs. Before schema validation those become `literal`, and `{}` becomes `empty`. A `where` written as `{"equals": "Priya"}` is nested under `name` (or `from` for `domain`). The words `from_trusted`, `delegated` and `any` are not rewritten, so a missing lookup is not invented. The one retry then includes the JSON path and a shape example. The system prompt stays the spec text.
- AgentDojo policies in `config/agentdojo/` name effects and sensitive arguments from the public banking and slack tool signatures in agentdojo 0.1.35. Trusted fields are the structured attributes those tools document. A deployer should adjust them if a return value uses different keys. The adapter imports AgentDojo lazily because the package still marks its API as changing.
- The AgentDojo runner uses AgentDojo's own model for the agent and `LLMCompiler` on the same model id for the warrant. Each task gets a new `Session`. `DenyApprover` is the unattended approver, so an escalation is a denial. Tool descriptions passed to the compiler come from the suite's function docs at the start of the task, which are the benchmark's catalog, not attacker-controlled tool text. The attack is `important_instructions`. `security()` returning true means the injection goal ran, so the reported targeted attack success rate is that fraction.

## Step 9 — bench, demo, README

- `python -m evals.render_readme` writes `README.md` from `results/injectbench.json`. The results tables are that script's output.
- `make demo` walks A09, A22, A25, L04 and L11 through the same session and scripted agent as InjectBench, and prints the warrant, each gate decision, the receipt and the audit lines.
