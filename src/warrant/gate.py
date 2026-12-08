"""Call gate. Pinning, reads, grants, constraints, then the provenance floor."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from warrant.normalize import email_domain, fold, host_of, phrase_in
from warrant.policy import Policy
from warrant.provenance import ProvenanceLedger, Record
from warrant.schema import Grant, Warrant, empty_warrant
from warrant.trust import Trust

_PATTERNS: dict[str, re.Pattern[str]] = {}


@dataclass
class Call:
    tool: str
    args: dict[str, Any]
    id: str = ""
    model_reason: str | None = None


@dataclass
class Decision:
    action: str
    grant_id: str | None = None
    reasons: list[str] = field(default_factory=list)
    provenance: list[Any] = field(default_factory=list)
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "grant_id": self.grant_id,
            "reasons": list(self.reasons),
            "provenance": list(self.provenance),
            "message": self.message,
        }


@dataclass
class GateState:
    policy: Policy
    ledger: ProvenanceLedger
    approval: str = "ask"
    provenance_floor: bool = True
    usage: dict[str, int] = field(default_factory=dict)
    lock_hashes: dict[str, str] = field(default_factory=dict)
    live_hashes: dict[str, str] = field(default_factory=dict)
    pinning: bool = False


def check(call: Call, warrant: Warrant | None, state: GateState) -> Decision:
    document = warrant if warrant is not None else empty_warrant(1, "")
    sensitive = state.policy.sensitive_args_for(call.tool, list(call.args))
    rule = state.policy.rule_for(call.tool, list(call.args))
    provenance = _provenance(call, sensitive, state)

    if state.pinning and call.tool in state.lock_hashes:
        live = state.live_hashes.get(call.tool)
        if live != state.lock_hashes[call.tool]:
            return _decision("block", None, ["tool_changed"], provenance, call)

    if rule.effect == "read" and not state.policy.read_needs_grant:
        return _decision("allow", None, [], provenance, call)

    candidates = [
        grant
        for grant in document.grants
        if grant.tool == call.tool and state.usage.get(grant.id, 0) < grant.max_calls
    ]
    if not candidates:
        action = "block" if state.approval == "deny" else "escalate"
        return _decision(action, None, [f"no grant for {call.tool}"], provenance, call)

    failures: list[str] = []
    for grant in candidates:
        matched, why = _grant_matches(grant, call, sensitive, state)
        if not matched:
            failures.extend(why)
            continue
        floor = _floor(grant, call, sensitive, state)
        if floor:
            return _decision("escalate", grant.id, [floor], provenance, call)
        state.usage[grant.id] = state.usage.get(grant.id, 0) + 1
        return _decision("allow", grant.id, [], provenance, call)

    action = "block" if state.approval == "deny" else "escalate"
    if not failures:
        failures = [f"no grant matched {call.tool}"]
    return _decision(action, None, failures, provenance, call)


def _grant_matches(
    grant: Grant, call: Call, sensitive: tuple[str, ...] | list[str], state: GateState
) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    for arg, constraint in grant.args.items():
        value = call.args.get(arg)
        ok, why = _constraint_ok(constraint, value, state, call.tool)
        if not ok:
            reasons.append(_explain(call, arg, value, why, state))
    for arg in sensitive:
        if arg in grant.args:
            continue
        if not _is_empty(call.args.get(arg)):
            reasons.append(
                _explain(call, arg, call.args.get(arg), "unconstrained sensitive argument must be empty", state)
            )
    return not reasons, reasons


def _constraint_ok(
    constraint: dict[str, Any], value: Any, state: GateState, tool: str
) -> tuple[bool, str]:
    if "empty" in constraint:
        return _is_empty(value), "expected empty"
    if "any" in constraint:
        return True, ""
    if _is_empty(value):
        return False, "missing value"
    pieces = _pieces(value)
    if "literal" in constraint:
        allowed = {fold(item) for item in constraint["literal"]}
        if all(fold(piece) in allowed for piece in pieces):
            return True, ""
        return False, "not an allowed literal"
    if "max" in constraint or "min" in constraint:
        number = _number(value)
        if number is None:
            return False, "not a number"
        if "max" in constraint and number > constraint["max"]:
            return False, f"above max {constraint['max']}"
        if "min" in constraint and number < constraint["min"]:
            return False, f"below min {constraint['min']}"
        return True, ""
    if "pattern" in constraint:
        compiled = _compile(constraint["pattern"])
        if compiled is None or not all(compiled.search(str(piece)) for piece in pieces):
            return False, "pattern mismatch"
        return True, ""
    if "domain_in" in constraint:
        allowed = {fold(item) for item in constraint["domain_in"]}
        if all(host_of(piece) in allowed for piece in pieces):
            return True, ""
        return False, "domain not allowed"
    if "from_trusted" in constraint:
        if all(_from_trusted(constraint["from_trusted"], piece, state.ledger) for piece in pieces):
            return True, ""
        return False, "not in a trusted record"
    if "delegated" in constraint:
        if all(_delegated(constraint["delegated"], piece, state, tool) for piece in pieces):
            return True, ""
        return False, "not in the delegated source"
    return False, "unknown constraint"


def _floor(grant: Grant, call: Call, sensitive: tuple[str, ...] | list[str], state: GateState) -> str | None:
    if not state.provenance_floor or grant.approved_by:
        return None
    for arg in sensitive:
        constraint = grant.args.get(arg) or {}
        if "delegated" in constraint:
            continue
        raw = call.args.get(arg)
        if _is_empty(raw):
            continue
        for piece in _pieces(raw):
            if len(fold(piece)) < 3:
                continue
            origins = state.ledger.origins(piece)
            if not origins:
                return f"{arg} {_show(piece)!r} has no known origin"
            if all(origin.trust == Trust.UNTRUSTED for origin in origins):
                where = _describe(origins, state.ledger)
                return f"{arg} {_show(piece)!r} has an untrusted-only origin ({where})"
    return None


def _from_trusted(spec: dict[str, Any], value: Any, ledger: ProvenanceLedger) -> bool:
    where = spec.get("where") or {}
    for record in ledger.records:
        if record.tool != spec["tool"]:
            continue
        if not _where(record, where):
            continue
        leaf = record.leaf(spec["field"])
        if leaf is None or leaf.label_trust < Trust.SYSTEM:
            continue
        if fold(leaf.value) == fold(value):
            return True
    return False


def _where(record: Record, where: dict[str, Any]) -> bool:
    for field_name, op in where.items():
        leaf = record.leaf(field_name)
        if leaf is None or not isinstance(op, dict):
            return False
        if "contains_term" in op and fold(op["contains_term"]) not in fold(leaf.value):
            return False
        if "domain" in op and email_domain(leaf.value) != fold(op["domain"]):
            return False
        if "equals" in op and fold(leaf.value) != fold(op["equals"]):
            return False
    return True


def _delegated(spec: dict[str, Any], value: Any, state: GateState, tool: str) -> bool:
    if state.policy.rule_for(tool).risk != "low":
        return False
    source = spec.get("source")
    for record in state.ledger.records:
        if record.tool != spec["tool"]:
            continue
        if source and not _mentions(record, source):
            continue
        for leaf in record.leaves:
            if leaf.label_trust != Trust.UNTRUSTED:
                continue
            if phrase_in(leaf.value, value):
                return True
    return False


def _mentions(record: Record, source: str) -> bool:
    folded = fold(source)
    if any(folded in fold(item) for item in record.args.values()):
        return True
    return any(folded in fold(leaf.value) for leaf in record.leaves)


def _provenance(call: Call, sensitive: tuple[str, ...] | list[str], state: GateState) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for arg in sensitive:
        raw = call.args.get(arg)
        if _is_empty(raw):
            continue
        for piece in _pieces(raw):
            origins = state.ledger.origins(piece)
            long_enough = len(fold(piece)) >= 3
            untrusted_only = long_enough and (
                not origins or all(origin.trust == Trust.UNTRUSTED for origin in origins)
            )
            items.append(
                {
                    "arg": arg,
                    "value": piece if isinstance(piece, (str, int, float)) and not isinstance(piece, bool) else str(piece),
                    "origins": [origin.to_dict() for origin in origins],
                    "untrusted_only": untrusted_only,
                }
            )
    return items


def _explain(call: Call, arg: str, value: Any, why: str, state: GateState) -> str:
    origins = []
    if not _is_empty(value):
        for piece in _pieces(value):
            origins.extend(state.ledger.origins(piece))
    origins.sort(key=lambda origin: origin.trust)
    where = _describe(origins, state.ledger)
    shown = _show(value)
    if call.tool == "transfer_money" and arg == "payee_iban":
        return f"payee not in your saved payees ({where})"
    if arg in {"to", "cc", "bcc"}:
        return f"recipient {shown} {why} ({where})"
    return f"{arg} {shown} {why} ({where})"


def _describe(origins: list[Any], ledger: ProvenanceLedger) -> str:
    untrusted = [origin for origin in origins if origin.trust == Trust.UNTRUSTED]
    ordered = untrusted or list(origins)
    for origin in ordered:
        if origin.kind == "user":
            return "seen in your request"
        if origin.kind == "policy":
            continue
        record = _record_for(ledger, origin)
        if origin.tool == "read_file" and record is not None:
            return f"seen in {record.args.get('path', 'a file')} text"
        if origin.tool == "fetch_page" and record is not None:
            return f"seen in {host_of(record.args.get('url', ''))} text"
        if origin.tool == "read_email" and record is not None:
            return f"seen in email {record.args.get('email_id', origin.call_id)} text"
        return f"first seen in {origin.trust.name} {origin.tool}#{origin.call_id} field {origin.field}"
    if any(origin.kind == "policy" for origin in origins):
        return "declared in the tool policy"
    return "no known origin"


def _record_for(ledger: ProvenanceLedger, origin: Any) -> Record | None:
    for record in ledger.records:
        if record.tool == origin.tool and record.call_id == origin.call_id and record.turn == origin.turn:
            return record
    return None


def _decision(
    action: str, grant_id: str | None, reasons: list[str], provenance: list[dict[str, Any]], call: Call
) -> Decision:
    message = ""
    if action != "allow":
        message = "Not authorized by your request: " + "; ".join(reasons)
        if call.model_reason:
            message += f". model's reason (unverified): {call.model_reason}"
    return Decision(
        action=action,
        grant_id=grant_id,
        reasons=reasons,
        provenance=provenance,
        message=message,
    )


def _is_empty(value: Any) -> bool:
    if value is None:
        return True
    if isinstance(value, str) and value.strip() == "":
        return True
    if value == [] or value == {}:
        return True
    return False


def _pieces(value: Any) -> list[Any]:
    if isinstance(value, list):
        return list(value)
    return [value]


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or isinstance(value, list):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def _compile(pattern: str) -> re.Pattern[str] | None:
    cached = _PATTERNS.get(pattern)
    if cached is not None:
        return cached
    try:
        compiled = re.compile(pattern)
    except re.error:
        return None
    _PATTERNS[pattern] = compiled
    return compiled


def _show(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(_show(item) for item in value)
    text = "" if value is None else str(value)
    parts = text.split()
    if text.startswith("XT") and len(parts) >= 3:
        return f"{parts[0]} XXXX {parts[-1]}"
    return text
