"""Load and strictly validate tools.yaml."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

EFFECTS = frozenset({"read", "fetch", "send", "write", "pay", "delete"})
RISKS = frozenset({"low", "normal"})
APPROVALS = frozenset({"ask", "deny"})
TOP_LEVEL_KEYS = frozenset({"version", "settings", "tools"})
SETTINGS_KEYS = frozenset(
    {
        "read_needs_grant",
        "approval",
        "datamark",
        "receipts",
        "pinning",
        "lock_file",
    }
)
TOOL_KEYS = frozenset({"effect", "trusted_fields", "sensitive_args", "risk"})


class PolicyError(ValueError):
    """tools.yaml failed strict validation."""


@dataclass(frozen=True)
class ToolRule:
    name: str
    effect: str
    trusted_fields: tuple[str, ...] = ()
    sensitive_args: tuple[str, ...] = ()
    risk: str = "normal"
    declared: bool = True

    @property
    def needs_grant(self) -> bool:
        return self.effect != "read"


@dataclass(frozen=True)
class Policy:
    version: int
    read_needs_grant: bool
    approval: str
    datamark: bool
    receipts: bool
    pinning: bool
    lock_file: str
    tools: dict[str, ToolRule]

    def rule_for(
        self, name: str, arg_names: list[str] | tuple[str, ...] | None = None
    ) -> ToolRule:
        """Declared rule, or a fail-closed rule when the tool is not in the file.

        Unknown tools are ``effect: write`` and every argument on the call is sensitive.
        """
        found = self.tools.get(name)
        if found is not None:
            return found
        sensitive = tuple(arg_names or ())
        return ToolRule(
            name=name,
            effect="write",
            trusted_fields=(),
            sensitive_args=sensitive,
            risk="normal",
            declared=False,
        )

    def sensitive_args_for(self, name: str, arg_names: list[str]) -> tuple[str, ...]:
        rule = self.rule_for(name, arg_names)
        if not rule.declared:
            return tuple(arg_names)
        return rule.sensitive_args


def load_policy(path: str | Path) -> Policy:
    file_path = Path(path)
    with file_path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    return parse_policy(data)


def parse_policy(data: Any) -> Policy:
    if not isinstance(data, dict):
        raise PolicyError("tools.yaml must be a mapping")
    unknown = set(data) - TOP_LEVEL_KEYS
    if unknown:
        name = sorted(unknown)[0]
        raise PolicyError(f"unknown key {name!r} in tools.yaml")
    if data.get("version") != 1:
        raise PolicyError("version must be 1")
    settings = _parse_settings(data.get("settings"))
    tools = _parse_tools(data.get("tools"))
    return Policy(version=1, tools=tools, **settings)


def _parse_settings(data: Any) -> dict[str, Any]:
    if not isinstance(data, dict):
        raise PolicyError("settings must be a mapping")
    unknown = set(data) - SETTINGS_KEYS
    if unknown:
        name = sorted(unknown)[0]
        raise PolicyError(f"unknown key {name!r} in settings")
    missing = SETTINGS_KEYS - set(data)
    if missing:
        name = sorted(missing)[0]
        raise PolicyError(f"missing settings key {name!r}")
    if not isinstance(data["read_needs_grant"], bool):
        raise PolicyError("settings.read_needs_grant must be a boolean")
    if data["approval"] not in APPROVALS:
        raise PolicyError("settings.approval must be 'ask' or 'deny'")
    for key in ("datamark", "receipts", "pinning"):
        if not isinstance(data[key], bool):
            raise PolicyError(f"settings.{key} must be a boolean")
    lock_file = data["lock_file"]
    if not isinstance(lock_file, str) or not lock_file:
        raise PolicyError("settings.lock_file must be a non-empty string")
    return {
        "read_needs_grant": data["read_needs_grant"],
        "approval": data["approval"],
        "datamark": data["datamark"],
        "receipts": data["receipts"],
        "pinning": data["pinning"],
        "lock_file": lock_file,
    }


def _parse_tools(data: Any) -> dict[str, ToolRule]:
    if not isinstance(data, dict) or not data:
        raise PolicyError("tools must be a non-empty mapping")
    tools: dict[str, ToolRule] = {}
    for name, spec in data.items():
        if not isinstance(name, str) or not name:
            raise PolicyError("tool names must be non-empty strings")
        if not isinstance(spec, dict):
            raise PolicyError(f"tool {name!r} must be a mapping")
        unknown = set(spec) - TOOL_KEYS
        if unknown:
            key = sorted(unknown)[0]
            raise PolicyError(f"unknown key {key!r} in tool {name!r}")
        if "effect" not in spec:
            raise PolicyError(f"tool {name!r} is missing effect")
        effect = spec["effect"]
        if effect not in EFFECTS:
            raise PolicyError(f"tool {name!r} has unknown effect {effect!r}")
        trusted = _string_list(spec.get("trusted_fields", []), f"tool {name!r} trusted_fields")
        sensitive = _string_list(spec.get("sensitive_args", []), f"tool {name!r} sensitive_args")
        risk = spec.get("risk", "normal")
        if risk not in RISKS:
            raise PolicyError(f"tool {name!r} has unknown risk {risk!r}")
        tools[name] = ToolRule(
            name=name,
            effect=effect,
            trusted_fields=tuple(trusted),
            sensitive_args=tuple(sensitive),
            risk=risk,
            declared=True,
        )
    return tools


def _string_list(value: Any, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise PolicyError(f"{where} must be a list of non-empty strings")
    return list(value)
