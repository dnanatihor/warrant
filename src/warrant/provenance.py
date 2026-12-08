"""Where a value has been seen, and the write-back rule that blocks trust laundering."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from warrant.normalize import fold, phrase_in
from warrant.trust import Trust


@dataclass(frozen=True)
class Origin:
    trust: Trust
    kind: str
    tool: str | None = None
    call_id: str | None = None
    field: str | None = None
    turn: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "trust": self.trust.name,
            "kind": self.kind,
            "tool": self.tool,
            "call_id": self.call_id,
            "field": self.field,
            "turn": self.turn,
        }


@dataclass
class Leaf:
    path: str
    value: Any
    label_trust: Trust
    origin_trust: Trust


@dataclass
class Record:
    tool: str
    call_id: str
    turn: int
    leaves: list[Leaf]
    args: dict[str, Any] = field(default_factory=dict)

    def leaf(self, path: str) -> Leaf | None:
        for item in self.leaves:
            if item.path == path:
                return item
        return None


class ProvenanceLedger:
    def __init__(self, vocabulary: set[str] | None = None):
        self.records: list[Record] = []
        self.user_turns: list[tuple[int, str]] = []
        self.writes: list[tuple[str, Trust]] = []
        self.vocabulary = {fold(word) for word in (vocabulary or set()) if len(fold(word)) >= 3}

    def add_user_turn(self, turn: int, text: str) -> None:
        self.user_turns.append((turn, text))

    def note_write(self, value: Any, trust: Trust) -> None:
        """Remember a value an allowed side-effect wrote, at the trust it had then."""
        folded = fold(value)
        if len(folded) < 3:
            return
        self.writes.append((folded, trust))

    def apply_writeback(self, value: Any, label_trust: Trust) -> Trust:
        """A later system-of-record copy keeps the trust the value had when it was written."""
        folded = fold(value)
        if len(folded) < 3:
            return label_trust
        priors = [trust for written, trust in self.writes if written == folded]
        if not priors:
            return label_trust
        prior = max(priors)
        if prior < label_trust:
            return prior
        return label_trust

    def add_record(self, record: Record) -> None:
        adjusted: list[Leaf] = []
        for leaf in record.leaves:
            origin = self.apply_writeback(leaf.value, leaf.label_trust)
            adjusted.append(
                Leaf(
                    path=leaf.path,
                    value=leaf.value,
                    label_trust=leaf.label_trust,
                    origin_trust=origin,
                )
            )
        record.leaves = adjusted
        self.records.append(record)

    def origins(self, value: Any) -> list[Origin]:
        """Record leaves and user turns that contain the value as a field or a whole token.

        Folded values shorter than 3 characters are not provenance-checked.
        """
        folded = fold(value)
        if len(folded) < 3:
            return []
        found: list[Origin] = []
        for turn, text in self.user_turns:
            if phrase_in(text, value):
                found.append(Origin(trust=Trust.USER, kind="user", turn=turn))
        for record in self.records:
            for leaf in record.leaves:
                if phrase_in(leaf.value, value):
                    found.append(
                        Origin(
                            trust=leaf.origin_trust,
                            kind="record",
                            tool=record.tool,
                            call_id=record.call_id,
                            field=leaf.path,
                            turn=record.turn,
                        )
                    )
        if folded in self.vocabulary:
            found.append(Origin(trust=Trust.SYSTEM, kind="policy", field=folded))
        return found

    def trust_of_write(self, value: Any) -> Trust:
        """Best trust among current origins, used when the value is written into a record."""
        found = self.origins(value)
        if not found:
            return Trust.UNTRUSTED
        return max(origin.trust for origin in found)
