#!/usr/bin/env python3
"""Build, digest-pin (@sha256), and register the Foundry Hosted Agent version (SSC-13).

Uses ACR remote build (``az acr build``), resolves the immutable manifest digest,
and registers an ``ImageBasedHostedAgentDefinition`` (container protocol ``2.0.0``)
in Microsoft Foundry so ``x-client-member-token`` is forwarded into the container.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from azure.ai.projects import AIProjectClient
from azure.ai.projects.models import (
    ContainerConfiguration,
    HostedAgentDefinition,
    ProtocolVersionRecord,
)
from azure.identity import DefaultAzureCredential

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUTS = REPO_ROOT / "deploy-outputs.json"
IMAGE_REPO = "neptune-member-services-agent"
AGENT_NAME = "neptune-member-services"


def build_and_pin_image(acr_name: str, acr_login_server: str, tag: str = "latest") -> str:
    """Build container in ACR and return immutable ``<server>/<repo>@sha256:...`` ref."""
    az = shutil.which("az")
    if not az:
        raise RuntimeError("az CLI is required to build and push the Hosted Agent image")
    subprocess.run(  # noqa: S603 (fixed az acr build command)
        [
            az,
            "acr",
            "build",
            "--registry",
            acr_name,
            "--image",
            f"{IMAGE_REPO}:{tag}",
            str(REPO_ROOT / "agent"),
        ],
        check=True,
    )
    proc = subprocess.run(  # noqa: S603 (fixed az acr manifest query)
        [
            az,
            "acr",
            "manifest",
            "show-metadata",
            "--registry",
            acr_name,
            "--name",
            f"{IMAGE_REPO}:{tag}",
            "--query",
            "digest",
            "-o",
            "tsv",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    digest = proc.stdout.strip()
    if not digest.startswith("sha256:"):
        raise RuntimeError(f"Expected sha256 digest from ACR, got: {digest!r}")
    return f"{acr_login_server}/{IMAGE_REPO}@{digest}"


def build_agent_env(outputs: dict[str, Any]) -> dict[str, str]:
    """Environment variables injected into the Hosted Agent container (zero secrets)."""
    env = {
        "MEMBER_TOKEN_ISSUER": outputs["memberTokenIssuer"],
        "MEMBER_TOKEN_AUDIENCE": f"{outputs['agentAppId']},{outputs['agentTokenAudience']}",
        "MEMBER_TOKEN_SCOPE": "Member.Access",
        "MEMBER_ID_CLAIM": outputs.get("agentMemberIdClaim") or outputs["memberIdClaim"],
        "NEPTUNE_OBO_CLIENT_ID": outputs["agentAppId"],
        "TOOLS_SCOPE": f"{outputs['memberTokenAudience']}/Tools.Invoke",
        "GATEWAY_URL": outputs["mcpEndpointUrl"],
        "NEPTUNE_MODEL_ENDPOINT": outputs["foundryEndpoint"],
        "MODEL_DEPLOYMENT": outputs["modelDeploymentName"],
    }
    if outputs.get("keyVaultUri"):
        env["OBO_KEY_VAULT_URI"] = outputs["keyVaultUri"]
    return env


def build_hosted_agent_definition(
    outputs: dict[str, Any], image_ref: str
) -> HostedAgentDefinition:
    """Build a Foundry HostedAgentDefinition pinned to ``image_ref`` (protocol 2.0.0)."""
    return HostedAgentDefinition(
        cpu="1",
        memory="2Gi",
        container_configuration=ContainerConfiguration(image=image_ref),
        protocol_versions=[ProtocolVersionRecord(protocol="responses", version="2.0.0")],
        environment_variables=build_agent_env(outputs),
    )


def register_hosted_agent(outputs: dict[str, Any], image_ref: str) -> dict[str, str]:
    """Create a new Hosted Agent version pinned to ``image_ref`` using protocol 2.0.0."""
    client = AIProjectClient(
        endpoint=outputs["foundryProjectEndpoint"],
        credential=DefaultAzureCredential(),
    )
    version = client.agents.create_version(
        agent_name=AGENT_NAME,
        definition=build_hosted_agent_definition(outputs, image_ref),
    )
    return {
        "agentName": version.name,
        "agentVersion": str(version.version),
        "agentImage": image_ref,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Build & deploy Foundry Hosted Agent.")
    parser.add_argument("--outputs", type=Path, default=DEFAULT_OUTPUTS)
    parser.add_argument(
        "--image", default="", help="Pre-built @sha256 image ref (skips ACR build)."
    )
    args = parser.parse_args()

    outputs = json.loads(args.outputs.read_text(encoding="utf-8"))
    image_ref = args.image or build_and_pin_image(outputs["acrName"], outputs["acrLoginServer"])
    result = register_hosted_agent(outputs, image_ref)

    outputs.update(result)
    args.outputs.write_text(json.dumps(outputs, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
