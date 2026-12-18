"""PlatformAdapter for Azure & Microsoft Foundry."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

PLATFORM_DIR = Path(__file__).resolve().parent
platform_name = "azure"


def run_proof(
    *,
    outputs: str | None = None,
    resource_group: str = "rg-az-payer-member-services",
    **_: object,
) -> int:
    script = PLATFORM_DIR / "scripts" / "prove_ssc07.py"
    cmd = [sys.executable, str(script), "--resource-group", resource_group]
    if outputs:
        cmd.extend(["--outputs", outputs])
    proc = subprocess.run(cmd, check=False)  # noqa: S603
    return proc.returncode


def ui_app_path() -> Path:
    return PLATFORM_DIR / "ui" / "app.py"
