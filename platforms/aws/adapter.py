"""PlatformAdapter for AWS Bedrock AgentCore."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

PLATFORM_DIR = Path(__file__).resolve().parent
platform_name = "aws"


def run_proof(*, stack: str = "PayerMemberServices", **_: object) -> int:
    script = PLATFORM_DIR / "scripts" / "prove_ssc07.py"
    proc = subprocess.run([sys.executable, str(script), stack], check=False)  # noqa: S603
    return proc.returncode


def ui_app_path() -> Path:
    return PLATFORM_DIR / "ui" / "app.py"
