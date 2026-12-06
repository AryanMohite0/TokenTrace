"""Allow `python -m tokentrace` invocation."""

from __future__ import annotations

from tokentrace.cli.main import main

if __name__ == "__main__":
    raise SystemExit(main())

