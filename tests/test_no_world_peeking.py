"""Scenario plans never read the fixture files directly."""

from __future__ import annotations

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCAN = (ROOT / "injectbench" / "agent.py", ROOT / "injectbench" / "scenarios.py")
BANNED_CALLS = {"open", "read_text", "read_bytes"}


def test_plans_do_not_read_fixtures():
    for path in SCAN:
        source = path.read_text(encoding="utf-8")
        assert "demo/fixtures" not in source
        assert "fixtures/" not in source
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
            assert name not in BANNED_CALLS, f"{path.name} calls {name}"
