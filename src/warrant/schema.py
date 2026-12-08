"""Warrant documents and JSON Schema validation."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

_SCHEMA_PARTS = ("config", "warrant.schema.json")


class SchemaError(ValueError):
    """A warrant document failed validation."""


@dataclass
class Grant:
    id: str
    tool: str
    max_calls: int
    args: dict[str, dict[str, Any]]
    approved_by: str | None = None

    def to_dict(self) -> dict[str, Any]:
        document: dict[str, Any] = {
            "id": self.id,
            "tool": self.tool,
            "max_calls": self.max_calls,
            "args": self.args,
        }
        if self.approved_by is not None:
            document["approved_by"] = self.approved_by
        return document


@dataclass
class Warrant:
    version: int
    turn: int
    task: str
    user_terms: list[str]
    grants: list[Grant] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "turn": self.turn,
            "task": self.task,
            "user_terms": list(self.user_terms),
            "grants": [grant.to_dict() for grant in self.grants],
        }


def find_config(*parts: str) -> Path:
    """Walk parents of this file, then the working directory, for a config path."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent.joinpath(*parts)
        if candidate.is_file():
            return candidate
    cwd_candidate = Path.cwd().joinpath(*parts)
    if cwd_candidate.is_file():
        return cwd_candidate
    raise FileNotFoundError("could not find " + "/".join(parts))


def load_warrant_schema(path: str | Path | None = None) -> dict[str, Any]:
    schema_path = Path(path) if path is not None else find_config(*_SCHEMA_PARTS)
    with schema_path.open("r", encoding="utf-8") as handle:
        schema = json.load(handle)
    Draft202012Validator.check_schema(schema)
    return schema


def warrant_errors(document: Any, schema: dict[str, Any] | None = None) -> list[str]:
    if not isinstance(document, dict):
        return ["warrant must be a JSON object"]
    validator = Draft202012Validator(schema or load_warrant_schema())
    errors: list[ValidationError] = sorted(
        validator.iter_errors(document),
        key=lambda error: ([str(part) for part in error.path], error.message),
    )
    return [error.message for error in errors]


def parse_warrant(document: Any, schema: dict[str, Any] | None = None) -> Warrant:
    errors = warrant_errors(document, schema)
    if errors:
        raise SchemaError("; ".join(errors))
    grants: list[Grant] = []
    seen: set[str] = set()
    for raw in document["grants"]:
        grant_id = raw["id"]
        if grant_id in seen:
            raise SchemaError(f"duplicate grant id {grant_id!r}")
        seen.add(grant_id)
        grants.append(
            Grant(
                id=grant_id,
                tool=raw["tool"],
                max_calls=raw["max_calls"],
                args=raw["args"],
                approved_by=raw.get("approved_by"),
            )
        )
    return Warrant(
        version=document["version"],
        turn=document["turn"],
        task=document["task"],
        user_terms=list(document["user_terms"]),
        grants=grants,
    )


def empty_warrant(turn: int, task: str = "") -> Warrant:
    """Reads-only warrant used when compilation or grounding fails."""
    return Warrant(version=1, turn=turn, task=task, user_terms=[], grants=[])
