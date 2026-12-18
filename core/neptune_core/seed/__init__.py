"""Single source of truth for synthetic Neptune Healthcare seed data."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SEED_DIR = Path(__file__).resolve().parent


def load_seed(name: str) -> list[dict[str, Any]]:
    """Load ``members``, ``plans``, or ``claims`` synthetic seed records."""
    path = SEED_DIR / f"{name}.json"
    return json.loads(path.read_text(encoding="utf-8"))
