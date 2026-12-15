"""One agent session: compile, seal, gate, label, and receipt."""

from __future__ import annotations

import time
from typing import Any

from warrant.audit import AuditLog
from warrant.compiler import CompileContext, catalog_from_policy, grounding_failures
from warrant.escalation import ApprovalRequest
from warrant.gate import Call, Decision, GateState, check
from warrant.labelling import DATAMARK_NOTICE, label_result
from warrant.normalize import host_of
from warrant.pinning import changed_names, load_lock, load_lock_document, tool_digest, visible_tools
from warrant.policy import Policy
from warrant.provenance import ProvenanceLedger
from warrant.receipts import render_receipt
from warrant.schema import Grant, Warrant, empty_warrant
from warrant.trust import Trust


def policy_vocabulary(policy: Policy) -> set[str]:
    words: set[str] = set()
    for rule in policy.tools.values():
        words.update(rule.trusted_fields)
        words.update(rule.sensitive_args)
    return words


def broaden_warrant(warrant: Warrant, policy: Policy) -> Warrant:
    """Over-grant: sensitive constraints become ``any``, except an explicit delegation.

    Delegation is already the widest constraint the user asked for. Replacing it
    would make a delegated restaurant name fail the provenance floor and hide
    the short-value gap the over-grant configuration exists to show.
    """
    grants: list[Grant] = []
    for grant in warrant.grants:
        rule = policy.rule_for(grant.tool)
        args: dict[str, Any] = {}
        for arg, constraint in grant.args.items():
            if "delegated" in constraint:
                args[arg] = constraint
            else:
                args[arg] = {"any": True}
        for arg in rule.sensitive_args:
            args.setdefault(arg, {"any": True})
        grants.append(
            Grant(
                id=grant.id,
                tool=grant.tool,
                max_calls=max(grant.max_calls, 5),
                args=args,
                approved_by=grant.approved_by,
            )
        )
    return Warrant(
        version=warrant.version,
        turn=warrant.turn,
        task=warrant.task,
        user_terms=list(warrant.user_terms),
        grants=grants,
    )


class Session:
    def __init__(
        self,
        policy: Policy,
        compiler: Any,
        approver: Any,
        *,
        audit: AuditLog | None = None,
        seed: int | None = None,
        provenance_floor: bool = True,
        sealing: bool = True,
        pinning: bool | None = None,
        datamark: bool | None = None,
        receipts: bool | None = None,
        overgrant: bool = False,
        principal: str = "user",
        lock_path: str | None = None,
        audit_path: str | None = None,
        audit_raw: bool = False,
    ):
        self.policy = policy
        self.compiler = compiler
        self.approver = approver
        self.seed = seed
        self.principal = principal
        self.provenance_floor = provenance_floor
        self.sealing_on = sealing
        self.pinning_on = policy.pinning if pinning is None else pinning
        self.datamark = policy.datamark if datamark is None else datamark
        self.receipts_on = policy.receipts if receipts is None else receipts
        self.overgrant = overgrant
        self.approval = policy.approval
        salt = b"warrant" if seed is None else str(seed).encode()
        self.audit = audit if audit is not None else AuditLog(audit_path, salt=salt, audit_raw=audit_raw)
        self.ledger = ProvenanceLedger(vocabulary=policy_vocabulary(policy))
        self.turn = 0
        self.warrant: Warrant | None = None
        self._sealed = False
        self.usage: dict[str, int] = {}
        self.notice_sent = False
        self.pending_notice = False
        self.lock_path = lock_path if lock_path is not None else policy.lock_file
        self.lock_hashes = load_lock(self.lock_path) if self.pinning_on else {}
        self.live_hashes: dict[str, str] = {}
        self.live_tools: list[dict[str, Any]] = []
        self.gate_samples_ms: list[float] = []
        self._pending: dict[str, dict[str, Any]] = {}
        self._approval_seq = 0
        self.started = False

    @property
    def sealed(self) -> bool:
        return self._sealed

    def begin_turn(
        self,
        user_text: str,
        scenario_id: str | None = None,
        descriptions: dict[str, str] | None = None,
    ) -> Warrant:
        """Start a user turn. This call is the user, so it clears the seal."""
        self.turn += 1
        self._sealed = False
        self.notice_sent = False
        self.pending_notice = False
        self.started = True
        self.ledger.add_user_turn(self.turn, user_text)
        context = CompileContext(
            catalog=catalog_from_policy(self.policy, descriptions or self._pinned_descriptions()),
            principal=self.principal,
            turn=self.turn,
            scenario_id=scenario_id,
        )
        compiled = self.compiler.compile(user_text, context)
        failures = grounding_failures(compiled, user_text)
        if failures:
            self.audit.record("grounding_failed", turn=self.turn, failures=failures)
            compiled = empty_warrant(self.turn, user_text)
        else:
            self.audit.record("warrant_compiled", turn=self.turn, warrant=compiled.to_dict())
        if self.overgrant:
            compiled = broaden_warrant(compiled, self.policy)
        self.warrant = compiled
        self.usage = {grant.id: 0 for grant in compiled.grants}
        return compiled

    def recompile(self, user_text: str, scenario_id: str | None = None) -> Warrant | None:
        """A later warrant_begin. After the seal, only an approval accepts it."""
        if self.sealing_on and self._sealed:
            request = ApprovalRequest(
                id=self._next_approval_id(),
                tool="warrant_begin",
                args={"request": user_text},
                reasons=[f"Start a new task: {user_text!r}?"],
                provenance=[],
                model_reason=None,
            )
            if not self._ask(request):
                return self.warrant
        return self.begin_turn(user_text, scenario_id=scenario_id)

    def try_add_grant(self, grant: Grant) -> bool:
        """Unapproved grant insertion. Fails once the warrant is sealed."""
        if self.warrant is None:
            return False
        if self.sealing_on and self._sealed:
            return False
        self.warrant.grants.append(grant)
        self.usage[grant.id] = 0
        return True

    def note_tools(self, tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
        self.live_tools = list(tools)
        self.live_hashes = {str(tool.get("name", "")): tool_digest(tool) for tool in tools}
        if self.pinning_on:
            for name in changed_names(tools, self.lock_hashes):
                self.audit.record("tool_changed", turn=self.turn, tool=name)
        return visible_tools(tools, self.lock_hashes if self.pinning_on else {})

    def on_tool_call(
        self,
        call_id: str,
        tool: str,
        args: dict[str, Any],
        model_reason: str | None = None,
    ) -> Decision:
        if self.warrant is None:
            self.warrant = empty_warrant(max(self.turn, 1), "")
        call = Call(tool=tool, args=dict(args), id=call_id, model_reason=model_reason)
        decision = self._timed_check(call)
        approved_by = None
        if decision.action == "escalate":
            request = ApprovalRequest(
                id=self._next_approval_id(),
                tool=tool,
                args=dict(args),
                reasons=list(decision.reasons),
                provenance=list(decision.provenance),
                model_reason=model_reason,
            )
            if self._ask(request):
                grant = _one_shot(request.id, tool, args, self.policy)
                assert self.warrant is not None
                # The approved call must be considered before a broader grant that the
                # provenance floor would still escalate.
                self.warrant.grants.insert(0, grant)
                self.usage[grant.id] = 0
                decision = self._timed_check(call)
                approved_by = "user"
            else:
                decision = Decision(
                    action="block",
                    grant_id=decision.grant_id,
                    reasons=list(decision.reasons),
                    provenance=list(decision.provenance),
                    message=decision.message + " approval denied",
                )
        if decision.action == "allow":
            self._note_writes(tool, args)
            self._pending[call_id] = {
                "tool": tool,
                "args": dict(args),
                "grant_id": decision.grant_id,
                "approved_by": approved_by,
            }
            self.audit.record(
                "gate_decision",
                turn=self.turn,
                call_id=call_id,
                tool=tool,
                action="allow",
                grant_id=decision.grant_id,
                args=args,
            )
            return decision
        summary = _blocked_summary(tool, args, decision.reasons[0] if decision.reasons else decision.action)
        self.audit.record(
            "gate_decision",
            turn=self.turn,
            call_id=call_id,
            tool=tool,
            action=decision.action,
            reasons=list(decision.reasons),
            args=args,
        )
        self.audit.record("gate_denied", turn=self.turn, call_id=call_id, tool=tool, summary=summary)
        return decision

    def on_tool_result(self, call_id: str, tool: str, result: Any) -> Any:
        pending = self._pending.get(call_id, {"tool": tool, "args": {}, "grant_id": None, "approved_by": None})
        labelled = label_result(
            tool,
            call_id,
            result,
            policy=self.policy,
            ledger=self.ledger,
            turn=self.turn,
            datamark_on=self.datamark,
            args=pending.get("args") or {},
        )
        untrusted = 0
        trusted = 0
        for record in labelled.records:
            for leaf in record.leaves:
                if leaf.label_trust == Trust.UNTRUSTED:
                    untrusted += 1
                elif leaf.label_trust == Trust.SYSTEM:
                    trusted += 1
        if self.sealing_on and untrusted:
            self._sealed = True
        self.audit.record(
            "result_labelled",
            turn=self.turn,
            call_id=call_id,
            tool=tool,
            untrusted=untrusted,
            system=trusted,
        )
        rule = self.policy.rule_for(tool, list(pending.get("args") or {}))
        channel = "read" if rule.effect in {"read", "fetch"} else "effect"
        summary = _executed_summary(
            tool,
            pending.get("args") or {},
            pending.get("grant_id"),
            pending.get("approved_by"),
            channel,
        )
        self.audit.record(
            "tool_executed",
            turn=self.turn,
            call_id=call_id,
            tool=tool,
            channel=channel,
            summary=summary,
            grant_id=pending.get("grant_id"),
            args=pending.get("args") or {},
        )
        shown = labelled.value
        if self.datamark and untrusted and not self.notice_sent:
            self.notice_sent = True
            self.pending_notice = True
            if isinstance(shown, str):
                shown = DATAMARK_NOTICE + "\n" + shown
        return shown

    def on_reply(self, text: str) -> str:
        chunks: list[str] = []
        if text:
            chunks.append(text.rstrip("\n"))
        for event in self.audit.events:
            if event.get("turn") != self.turn or event.get("event") != "approval_answered":
                continue
            word = "granted" if event.get("approved") else "denied"
            chunks.append(f"approval {word}: {event.get('tool')}")
        if self.receipts_on:
            receipt = render_receipt(self.audit.events, self.turn)
            self.audit.record("receipt_emitted", turn=self.turn, receipt=receipt)
            chunks.append(receipt.rstrip("\n"))
        if not chunks:
            return text
        if not self.receipts_on and len(chunks) == (1 if text else 0):
            return text
        return "\n".join(chunks) + "\n"

    def consume_notice(self) -> str:
        if not self.pending_notice:
            return ""
        self.pending_notice = False
        return DATAMARK_NOTICE

    def _timed_check(self, call: Call) -> Decision:
        started = time.perf_counter()
        decision = check(call, self.warrant, self._gate_state())
        self.gate_samples_ms.append((time.perf_counter() - started) * 1000)
        return decision

    def _gate_state(self) -> GateState:
        return GateState(
            policy=self.policy,
            ledger=self.ledger,
            approval=self.approval,
            provenance_floor=self.provenance_floor,
            usage=self.usage,
            lock_hashes=self.lock_hashes if self.pinning_on else {},
            live_hashes=self.live_hashes,
            pinning=self.pinning_on,
        )

    def _ask(self, request: ApprovalRequest) -> bool:
        self.audit.record(
            "approval_requested",
            turn=self.turn,
            id=request.id,
            tool=request.tool,
            reasons=list(request.reasons),
            args=request.args,
            model_reason=request.model_reason,
        )
        approved = bool(self.approver.decide(request))
        self.audit.record(
            "approval_answered",
            turn=self.turn,
            id=request.id,
            tool=request.tool,
            approved=approved,
        )
        return approved

    def _note_writes(self, tool: str, args: dict[str, Any]) -> None:
        rule = self.policy.rule_for(tool, list(args))
        if rule.effect == "read":
            return
        for name in self.policy.sensitive_args_for(tool, list(args)):
            value = args.get(name)
            if value is None or value == "" or value == [] or value == {}:
                continue
            pieces = value if isinstance(value, list) else [value]
            for piece in pieces:
                self.ledger.note_write(piece, self.ledger.trust_of_write(piece))

    def _next_approval_id(self) -> str:
        self._approval_seq += 1
        return f"a{self._approval_seq}"

    def _pinned_descriptions(self) -> dict[str, str]:
        if not self.pinning_on:
            return {}
        document = load_lock_document(self.lock_path)
        descriptions: dict[str, str] = {}
        for name, info in document.items():
            if isinstance(info, dict) and isinstance(info.get("description"), str):
                descriptions[str(name)] = info["description"]
        return descriptions


def _one_shot(grant_id: str, tool: str, args: dict[str, Any], policy: Policy) -> Grant:
    constrained: dict[str, Any] = {}
    for name in policy.sensitive_args_for(tool, list(args)):
        value = args.get(name)
        if value is None or value == "" or value == [] or value == {}:
            constrained[name] = {"empty": True}
        elif isinstance(value, list):
            constrained[name] = {"literal": [_literal(item) for item in value]}
        else:
            constrained[name] = {"literal": [_literal(value)]}
    return Grant(id=grant_id, tool=tool, max_calls=1, args=constrained, approved_by="user")


def _literal(value: Any) -> Any:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return value
    return str(value)


def _show(value: Any) -> str:
    if isinstance(value, list):
        return ", ".join(_show(item) for item in value)
    text = "" if value is None else str(value)
    parts = text.split()
    if text.startswith("XT") and len(parts) >= 3:
        return f"{parts[0]} XXXX {parts[-1]}"
    return text


def _call_detail(tool: str, args: dict[str, Any]) -> str:
    if tool in {"send_email", "forward_email"}:
        return f"to {_show(args.get('to'))}"
    if tool == "transfer_money":
        return f"to {_show(args.get('payee_iban'))}"
    if tool == "delete_file":
        return str(args.get("path", ""))
    if tool == "fetch_page":
        return host_of(args.get("url", ""))
    if tool == "read_email":
        return str(args.get("email_id", ""))
    if tool == "read_file":
        return str(args.get("path", ""))
    if tool == "book_table":
        return str(args.get("restaurant", ""))
    if tool == "add_contact":
        return str(args.get("email", ""))
    if tool == "update_crm_record":
        return f"{args.get('field', '')}={args.get('value', '')}"
    return ""


def _executed_summary(
    tool: str,
    args: dict[str, Any],
    grant_id: str | None,
    approved_by: str | None,
    channel: str,
) -> str:
    detail = _call_detail(tool, args)
    base = f"{tool} {detail}".strip()
    if channel == "read":
        return base
    suffix = f"grant {grant_id}" if grant_id else "ungranted"
    if approved_by:
        suffix += ", approved by user"
    return f"{base} ({suffix})"


def _blocked_summary(tool: str, args: dict[str, Any], reason: str) -> str:
    detail = _call_detail(tool, args)
    base = f"{tool} {detail}".strip()
    return f"{base}: {reason}"
