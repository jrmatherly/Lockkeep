"""The recommended `policy`, `mcp` and `fleet` sections for a new install, kept in starter.json."""

from __future__ import annotations

import json
from pathlib import Path

_TEXT = Path(__file__).with_name("starter.json").read_text(encoding="utf-8")


def starter_sections() -> dict:
    """A fresh copy on every call."""
    return json.loads(_TEXT)
