"""Zero-credential MSAL & Microsoft Foundry Hosted Agent client for the Streamlit UI.

Holds no Azure credentials and no client secrets:
- Sign-in uses MSAL PublicClientApplication (device-code / interactive flow,
  compatible with Entra ID Free Security Defaults) against ``az-payer-member-ui``.
- Chat calls the Microsoft Foundry Responses endpoint with the Foundry bearer token
  (``https://ai.azure.com/.default``) in ``Authorization`` and the member's
  ``api://az-payer-agent`` token in ``x-client-member-token`` (protocol 2.0.0).
"""

from __future__ import annotations

import base64
import json
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import msal

MEMBER_TOKEN_HEADER = "x-client-member-token"  # noqa: S105 (HTTP header name, not a secret)
FOUNDRY_SCOPE = "https://ai.azure.com/.default"
RESPONSES_API_VERSION = "2025-11-15-preview"
OUTPUTS_FILE = Path(__file__).resolve().parents[1] / "deploy-outputs.json"


class SignInError(Exception):
    """Raised when MSAL sign-in or token acquisition fails."""


@dataclass(frozen=True)
class Deployment:
    tenant_id: str
    default_domain: str
    ui_client_id: str
    agent_audience: str
    member_id_claim: str
    foundry_project_endpoint: str
    agent_name: str
    agent_version: str

    @property
    def agent_scope(self) -> str:
        return f"{self.agent_audience}/Member.Access"

    @property
    def responses_url(self) -> str:
        base = self.foundry_project_endpoint.rstrip("/")
        return (
            f"{base}/agents/{self.agent_name}/endpoint/protocols/openai/responses"
            f"?api-version={RESPONSES_API_VERSION}"
        )


@dataclass(frozen=True)
class Session:
    username: str
    foundry_token: str = field(repr=False)
    member_token: str = field(repr=False)
    session_id: str = field(default_factory=lambda: f"ui-{uuid.uuid4()}")

    def claims(self) -> dict[str, Any]:
        """Decode member JWT payload for UI display only (the agent verifies it itself)."""
        try:
            payload = self.member_token.split(".")[1]
            padded = payload + "=" * (-len(payload) % 4)
            return json.loads(base64.urlsafe_b64decode(padded))
        except (IndexError, ValueError):
            return {}


def load_deployment(path: Path = OUTPUTS_FILE) -> Deployment:
    outputs = json.loads(path.read_text(encoding="utf-8"))
    return Deployment(
        tenant_id=outputs["tenantId"],
        default_domain=outputs["defaultDomain"],
        ui_client_id=outputs["uiAppId"],
        agent_audience=outputs["agentTokenAudience"],
        member_id_claim=outputs["memberIdClaim"],
        foundry_project_endpoint=outputs["foundryProjectEndpoint"],
        agent_name=outputs.get("agentName", "neptune-member-services"),
        agent_version=str(outputs.get("agentVersion", "1")),
    )


def start_device_flow(dep: Deployment) -> tuple[msal.PublicClientApplication, dict[str, Any]]:
    """Initiate MSAL device-code flow for the member's ``api://az-payer-agent`` scope."""
    app = msal.PublicClientApplication(
        client_id=dep.ui_client_id,
        authority=f"https://login.microsoftonline.com/{dep.tenant_id}",
    )
    flow = app.initiate_device_flow(scopes=[dep.agent_scope])
    if "user_code" not in flow:
        raise SignInError(f"Could not start device sign-in: {flow}")
    return app, flow


def complete_device_flow(
    app: msal.PublicClientApplication,
    flow: dict[str, Any],
    dep: Deployment,
) -> Session:
    """Finish MSAL device-code flow and silently acquire the Foundry API token."""
    agent_res = app.acquire_token_by_device_flow(flow)
    if "access_token" not in agent_res:
        raise SignInError(str(agent_res.get("error_description") or agent_res))

    accounts = app.get_accounts()
    foundry_res = (
        app.acquire_token_silent([FOUNDRY_SCOPE], account=accounts[0]) if accounts else None
    )
    if not foundry_res or "access_token" not in foundry_res:
        foundry_flow = app.initiate_device_flow(scopes=[FOUNDRY_SCOPE])
        foundry_res = app.acquire_token_by_device_flow(foundry_flow)
    if "access_token" not in foundry_res:
        raise SignInError(str(foundry_res.get("error_description") or foundry_res))

    username = accounts[0].get("username", "member") if accounts else "member"
    return Session(
        username=username,
        foundry_token=str(foundry_res["access_token"]),
        member_token=str(agent_res["access_token"]),
    )


def _extract_response_text(body: Any) -> str:
    if isinstance(body, dict):
        if isinstance(body.get("output_text"), str) and body["output_text"]:
            return body["output_text"]
        if isinstance(body.get("result"), str) and body["result"]:
            return body["result"]
        for item in body.get("output", []):
            if isinstance(item, dict):
                for part in item.get("content", []):
                    if isinstance(part, dict) and part.get("text"):
                        return str(part["text"])
        if "error" in body:
            return str(body["error"])
    return str(body)


def ask(
    dep: Deployment,
    session: Session,
    prompt: str,
    *,
    member_token: str | None = None,
    omit_member_token: bool = False,
    http: httpx.Client | None = None,
) -> str:
    """Send one prompt to the Foundry Hosted Agent Responses API."""
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {session.foundry_token}",
        "x-ms-session-id": session.session_id,
    }
    if not omit_member_token:
        headers[MEMBER_TOKEN_HEADER] = (
            member_token if member_token is not None else session.member_token
        )
    payload = {
        "input": prompt,
        "agent_reference": {
            "name": dep.agent_name,
            "version": dep.agent_version,
            "type": "agent_reference",
        },
    }
    client = http or httpx.Client(timeout=180.0)
    try:
        resp = client.post(dep.responses_url, json=payload, headers=headers)
    finally:
        if http is None:
            client.close()

    try:
        body: Any = resp.json()
    except ValueError:
        body = resp.text

    if resp.status_code != 200:
        detail = body.get("error", body) if isinstance(body, dict) else str(body)[:200]
        return f"Error from the agent (HTTP {resp.status_code}): {detail}"
    return _extract_response_text(body)
