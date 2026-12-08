"""Command-line entry point. Commands are implemented with the proxy."""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    print("warrant: commands are not available yet", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
