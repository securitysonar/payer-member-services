"""PlatformAdapter stub for ONUG Agentic AI Overlay (AOMC on DGX Spark / local)."""

from __future__ import annotations

platform_name = "onug-plane"


def run_proof(*, controls_mode: str = "on", **_: object) -> int:
    raise NotImplementedError(
        f"onug-plane platform is scaffolded (M0, controls_mode={controls_mode!r}). "
        "Implement Docker Compose (linux/arm64 DGX Spark) + AOMC MCP gateway + Postgres/MinIO WORM."
    )
