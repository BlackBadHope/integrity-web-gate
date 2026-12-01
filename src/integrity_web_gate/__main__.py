"""Entry point for `python -m integrity_web_gate`."""
from __future__ import annotations

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
