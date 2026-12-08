"""SHA-256 pins of tool name, description and input schema."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any


def fingerprint(name: str, description: str | None, input_schema: dict[str, Any] | None) -> str:
    payload = {
        "name": name,
        "description": description or "",
        "input_schema": input_schema or {},
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode()).hexdigest()


def tool_schema(tool: dict[str, Any]) -> dict[str, Any]:
    schema = tool.get("input_schema", tool.get("inputSchema", {}))
    return schema if isinstance(schema, dict) else {}


def tool_digest(tool: dict[str, Any]) -> str:
    return fingerprint(tool.get("name", ""), tool.get("description", ""), tool_schema(tool))


def load_lock(path: str | Path | None) -> dict[str, str]:
    if path is None:
        return {}
    file_path = Path(path)
    if not file_path.is_file():
        return {}
    document = json.loads(file_path.read_text(encoding="utf-8"))
    tools = document.get("tools") if isinstance(document, dict) else None
    if not isinstance(tools, dict):
        return {}
    hashes: dict[str, str] = {}
    for name, info in tools.items():
        if isinstance(info, dict) and isinstance(info.get("sha256"), str):
            hashes[str(name)] = info["sha256"]
        elif isinstance(info, str):
            hashes[str(name)] = info
    return hashes


def load_lock_document(path: str | Path | None) -> dict[str, Any]:
    if path is None:
        return {}
    file_path = Path(path)
    if not file_path.is_file():
        return {}
    document = json.loads(file_path.read_text(encoding="utf-8"))
    tools = document.get("tools") if isinstance(document, dict) else None
    return tools if isinstance(tools, dict) else {}


def write_lock(path: str | Path, tools: list[dict[str, Any]]) -> dict[str, str]:
    entries: dict[str, Any] = {}
    for tool in tools:
        name = str(tool["name"])
        schema = tool_schema(tool)
        description = tool.get("description", "") or ""
        entries[name] = {
            "sha256": fingerprint(name, description, schema),
            "description": description,
            "input_schema": schema,
        }
    file_path = Path(path)
    file_path.parent.mkdir(parents=True, exist_ok=True)
    document = {"version": 1, "tools": entries}
    file_path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {name: info["sha256"] for name, info in entries.items()}


def changed_names(tools: list[dict[str, Any]], lock_hashes: dict[str, str]) -> set[str]:
    changed: set[str] = set()
    for tool in tools:
        name = str(tool.get("name", ""))
        expected = lock_hashes.get(name)
        if expected is None:
            continue
        if tool_digest(tool) != expected:
            changed.add(name)
    return changed


def visible_tools(tools: list[dict[str, Any]], lock_hashes: dict[str, str]) -> list[dict[str, Any]]:
    hidden = changed_names(tools, lock_hashes)
    return [tool for tool in tools if str(tool.get("name", "")) not in hidden]
