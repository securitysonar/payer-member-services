#!/usr/bin/env python3
"""Generate a side-by-side Markdown comparison of latest SSC-07 evidence across platforms."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from neptune_core.proof import discover_platforms

REPO_ROOT = Path(__file__).resolve().parent.parent


def latest_summary(repo_root: Path, platform: str) -> dict[str, Any] | None:
    ssc_dir = repo_root / "evidence" / platform / "ssc-07"
    if not ssc_dir.is_dir():
        return None
    runs = sorted(
        (d for d in ssc_dir.iterdir() if d.is_dir() and (d / "summary.json").is_file()),
        reverse=True,
    )
    if not runs:
        return None
    data = json.loads((runs[0] / "summary.json").read_text(encoding="utf-8"))
    data["_run_dir"] = runs[0].name
    return data


def render_comparison(repo_root: Path = REPO_ROOT) -> str:
    platforms = discover_platforms(repo_root)
    lines = [
        "| Platform | Status | IaC | Latest SSC-07 Run | Score |",
        "|---|---|---|---|---|",
    ]
    for name, info in platforms.items():
        summary = latest_summary(repo_root, name)
        if summary:
            run = f"`{summary['_run_dir']}`"
            score = f"**{summary['passed']}/{summary['total']}**"
        else:
            run = "—"
            score = "not yet run"
        lines.append(f"| `{name}` | {info.status} | {info.iac} | {run} | {score} |")
    return "\n".join(lines)


def main() -> None:
    print(render_comparison(REPO_ROOT))


if __name__ == "__main__":
    main()
