"""PlatformAdapter stub for Google Cloud (Vertex AI Agent Engine / ADK)."""

from __future__ import annotations

platform_name = "gcp"


def run_proof(**_: object) -> int:
    raise NotImplementedError(
        "GCP platform is scaffolded (M0). Implement Terraform + Cloud Run/ADK + adapter first."
    )
