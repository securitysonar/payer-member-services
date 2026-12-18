#!/usr/bin/env python3
"""Idempotent Microsoft Entra ID bootstrap for Neptune Healthcare (M2).

Creates and configures the four Entra App Registrations (outside ARM):
  1. az-payer-tools-api        — audience api://az-payer-tools, scope Tools.Invoke,
                                 directory extension ``member_id`` optional claim.
  2. az-payer-agent-api        — audience api://az-payer-agent, scope Member.Access,
                                 OBO pre-authorized to az-payer-tools-api, optional
                                 UAMI Federated Identity Credential (secretless OBO).
  3. az-payer-member-ui        — public client for Streamlit UI & MSAL test harness.
  4. az-payer-functions-backend — EasyAuth audience api://az-payer-functions-backend,
                                 appRoleAssignmentRequired=true, Gateway.Invoke role
                                 assigned exclusively to APIM's Managed Identity.

Writes non-secret IDs and the exact ``extension_<appId>_member_id`` claim name into
``deploy-outputs.json`` (merging with any existing keys). Use ``--cleanup`` to remove
the four app registrations on teardown.
"""

from __future__ import annotations

import argparse
import json
import uuid
from pathlib import Path
from typing import Any

import httpx
from azure.identity import DefaultAzureCredential

GRAPH_BASE = "https://graph.microsoft.com/v1.0"
GRAPH_SCOPE = "https://graph.microsoft.com/.default"

NAMESPACE = uuid.UUID("7f44a2a0-4a7e-4b02-9a5f-1e0b8f0a7e01")
SCOPE_TOOLS_INVOKE_ID = str(uuid.uuid5(NAMESPACE, "az-payer-tools/Tools.Invoke"))
SCOPE_MEMBER_ACCESS_ID = str(uuid.uuid5(NAMESPACE, "az-payer-agent/Member.Access"))
ROLE_GATEWAY_INVOKE_ID = str(uuid.uuid5(NAMESPACE, "az-payer-functions/Gateway.Invoke"))

APP_NAMES = {
    "tools": "az-payer-tools-api",
    "agent": "az-payer-agent-api",
    "ui": "az-payer-member-ui",
    "functions": "az-payer-functions-backend",
}

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUTS = REPO_ROOT / "deploy-outputs.json"


def extension_claim_name(tools_app_id: str, prop_name: str = "member_id") -> str:
    """Entra directory extension claim format: extension_<appIdNoHyphens>_<propName>."""
    return f"extension_{tools_app_id.replace('-', '')}_{prop_name}"


class GraphClient:
    """Minimal Microsoft Graph v1.0 REST client authenticated via DefaultAzureCredential."""

    def __init__(self, http: httpx.Client | None = None, token: str | None = None) -> None:
        self._http = http or httpx.Client(timeout=30.0)
        self._token = token
        self._credential = None if token else DefaultAzureCredential()

    def _headers(self) -> dict[str, str]:
        if self._token is None:
            if self._credential is None:
                raise RuntimeError("No Graph token or Azure credential configured")
            self._token = self._credential.get_token(GRAPH_SCOPE).token
        return {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
        }

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        url = f"{GRAPH_BASE}{path}"
        resp = self._http.request(
            method,
            url,
            params=params,
            json=json_body,
            headers=self._headers(),
        )
        if resp.status_code >= 400:
            raise RuntimeError(f"Graph {method} {path} failed ({resp.status_code}): {resp.text}")
        if resp.status_code == 204 or not resp.content:
            return {}
        return resp.json()


def get_tenant_info(graph: GraphClient) -> dict[str, str]:
    org = graph.request(
        "GET", "/organization", params={"$select": "id,verifiedDomains"}
    )["value"][0]
    default_domain = next(
        (d["name"] for d in org.get("verifiedDomains", []) if d.get("isDefault")),
        org["verifiedDomains"][0]["name"],
    )
    return {"tenantId": org["id"], "defaultDomain": default_domain}


def find_app(graph: GraphClient, display_name: str) -> dict[str, Any] | None:
    resp = graph.request(
        "GET",
        "/applications",
        params={"$filter": f"displayName eq '{display_name}'"},
    )
    apps = resp.get("value", [])
    return apps[0] if apps else None


def ensure_app(
    graph: GraphClient,
    display_name: str,
    body: dict[str, Any],
) -> dict[str, Any]:
    existing = find_app(graph, display_name)
    if existing:
        graph.request("PATCH", f"/applications/{existing['id']}", json_body=body)
        return graph.request("GET", f"/applications/{existing['id']}")
    return graph.request(
        "POST",
        "/applications",
        json_body={"displayName": display_name, "signInAudience": "AzureADMyOrg", **body},
    )


def ensure_sp(
    graph: GraphClient,
    app_id: str,
    *,
    app_role_assignment_required: bool = False,
) -> dict[str, Any]:
    resp = graph.request(
        "GET",
        "/servicePrincipals",
        params={"$filter": f"appId eq '{app_id}'"},
    )
    sps = resp.get("value", [])
    if sps:
        sp = sps[0]
    else:
        sp = graph.request("POST", "/servicePrincipals", json_body={"appId": app_id})
    if sp.get("appRoleAssignmentRequired") != app_role_assignment_required:
        graph.request(
            "PATCH",
            f"/servicePrincipals/{sp['id']}",
            json_body={"appRoleAssignmentRequired": app_role_assignment_required},
        )
        sp["appRoleAssignmentRequired"] = app_role_assignment_required
    return sp


def ensure_extension_property(
    graph: GraphClient,
    app_object_id: str,
    app_id: str,
    prop_name: str = "member_id",
) -> str:
    expected = extension_claim_name(app_id, prop_name)
    existing = graph.request(
        "GET", f"/applications/{app_object_id}/extensionProperties"
    ).get("value", [])
    if not any(p.get("name") == expected for p in existing):
        graph.request(
            "POST",
            f"/applications/{app_object_id}/extensionProperties",
            json_body={
                "name": prop_name,
                "dataType": "String",
                "targetObjects": ["User"],
            },
        )
    return expected


def ensure_optional_member_claim(
    graph: GraphClient,
    app_object_id: str,
    claim_name: str,
) -> None:
    graph.request(
        "PATCH",
        f"/applications/{app_object_id}",
        json_body={
            "optionalClaims": {
                "accessToken": [
                    {
                        "name": claim_name,
                        "source": "user",
                        "essential": False,
                        "additionalProperties": [],
                    }
                ],
                "idToken": [
                    {
                        "name": claim_name,
                        "source": "user",
                        "essential": False,
                        "additionalProperties": [],
                    }
                ],
            }
        },
    )


def ensure_app_role_assignment(
    graph: GraphClient,
    *,
    principal_id: str,
    resource_sp_id: str,
    app_role_id: str,
) -> None:
    existing = graph.request(
        "GET", f"/servicePrincipals/{resource_sp_id}/appRoleAssignedTo"
    ).get("value", [])
    if any(
        a.get("principalId") == principal_id and a.get("appRoleId") == app_role_id
        for a in existing
    ):
        return
    graph.request(
        "POST",
        f"/servicePrincipals/{resource_sp_id}/appRoleAssignedTo",
        json_body={
            "principalId": principal_id,
            "resourceId": resource_sp_id,
            "appRoleId": app_role_id,
        },
    )


def ensure_uami_federated_credential(
    graph: GraphClient,
    *,
    app_object_id: str,
    tenant_id: str,
    uami_principal_id: str,
    cred_name: str = "uami-obo-federated-credential",
) -> None:
    existing = graph.request(
        "GET", f"/applications/{app_object_id}/federatedIdentityCredentials"
    ).get("value", [])
    if any(c.get("name") == cred_name for c in existing):
        return
    graph.request(
        "POST",
        f"/applications/{app_object_id}/federatedIdentityCredentials",
        json_body={
            "name": cred_name,
            "issuer": f"https://login.microsoftonline.com/{tenant_id}/v2.0",
            "subject": uami_principal_id,
            "audiences": ["api://AzureADTokenExchange"],
            "description": "Secretless OBO via Managed Identity / Entra Agent Identity (SSC-03)",
        },
    )


def setup_entra(
    graph: GraphClient,
    *,
    apim_principal_id: str = "",
    agent_uami_principal_id: str = "",
    extra_obo_principals: list[tuple[str, str]] | None = None,
) -> dict[str, Any]:
    tenant = get_tenant_info(graph)
    tenant_id = tenant["tenantId"]

    # 1. az-payer-tools-api (APIM MCP Gateway & backend tools audience)
    tools_app = ensure_app(
        graph,
        APP_NAMES["tools"],
        {
            "identifierUris": ["api://az-payer-tools"],
            "api": {
                "requestedAccessTokenVersion": 2,
                "oauth2PermissionScopes": [
                    {
                        "id": SCOPE_TOOLS_INVOKE_ID,
                        "adminConsentDescription": "Invoke Neptune Healthcare member tools.",
                        "adminConsentDisplayName": "Invoke member tools",
                        "isEnabled": True,
                        "type": "User",
                        "userConsentDescription": "Invoke member tools on your behalf.",
                        "userConsentDisplayName": "Invoke member tools",
                        "value": "Tools.Invoke",
                    }
                ],
            },
        },
    )
    tools_sp = ensure_sp(graph, tools_app["appId"])
    claim_name = ensure_extension_property(graph, tools_app["id"], tools_app["appId"], "member_id")
    ensure_optional_member_claim(graph, tools_app["id"], claim_name)

    # 2. az-payer-agent-api (Foundry Hosted Agent audience + OBO caller)
    agent_app = ensure_app(
        graph,
        APP_NAMES["agent"],
        {
            "identifierUris": ["api://az-payer-agent"],
            "api": {
                "requestedAccessTokenVersion": 2,
                "oauth2PermissionScopes": [
                    {
                        "id": SCOPE_MEMBER_ACCESS_ID,
                        "adminConsentDescription": "Access the member services AI agent.",
                        "adminConsentDisplayName": "Access member services agent",
                        "isEnabled": True,
                        "type": "User",
                        "userConsentDescription": "Access the member services agent.",
                        "userConsentDisplayName": "Access member services agent",
                        "value": "Member.Access",
                    }
                ],
            },
            "requiredResourceAccess": [
                {
                    "resourceAppId": tools_app["appId"],
                    "resourceAccess": [{"id": SCOPE_TOOLS_INVOKE_ID, "type": "Scope"}],
                }
            ],
        },
    )
    agent_sp = ensure_sp(graph, agent_app["appId"])
    agent_claim_name = ensure_extension_property(
        graph, agent_app["id"], agent_app["appId"], "member_id"
    )
    ensure_optional_member_claim(graph, agent_app["id"], agent_claim_name)

    if agent_uami_principal_id:
        ensure_uami_federated_credential(
            graph,
            app_object_id=agent_app["id"],
            tenant_id=tenant_id,
            uami_principal_id=agent_uami_principal_id,
        )
    for cred_name, principal_id in extra_obo_principals or []:
        if principal_id:
            ensure_uami_federated_credential(
                graph,
                app_object_id=agent_app["id"],
                tenant_id=tenant_id,
                uami_principal_id=principal_id,
                cred_name=cred_name,
            )

    # 3. az-payer-member-ui (Public Client for Streamlit UI & test harness)
    ui_app = ensure_app(
        graph,
        APP_NAMES["ui"],
        {
            "isFallbackPublicClient": True,
            "publicClient": {
                "redirectUris": [
                    "http://localhost:8501",
                    "http://localhost",
                ]
            },
            "requiredResourceAccess": [
                {
                    "resourceAppId": agent_app["appId"],
                    "resourceAccess": [{"id": SCOPE_MEMBER_ACCESS_ID, "type": "Scope"}],
                },
                {
                    "resourceAppId": tools_app["appId"],
                    "resourceAccess": [{"id": SCOPE_TOOLS_INVOKE_ID, "type": "Scope"}],
                },
            ],
        },
    )
    ensure_sp(graph, ui_app["appId"])

    # Pre-authorize UI -> agent-api and agent-api/UI -> tools-api (no consent prompts).
    graph.request(
        "PATCH",
        f"/applications/{agent_app['id']}",
        json_body={
            "api": {
                "preAuthorizedApplications": [
                    {
                        "appId": ui_app["appId"],
                        "delegatedPermissionIds": [SCOPE_MEMBER_ACCESS_ID],
                    }
                ]
            }
        },
    )
    graph.request(
        "PATCH",
        f"/applications/{tools_app['id']}",
        json_body={
            "api": {
                "preAuthorizedApplications": [
                    {
                        "appId": agent_app["appId"],
                        "delegatedPermissionIds": [SCOPE_TOOLS_INVOKE_ID],
                    },
                    {
                        "appId": ui_app["appId"],
                        "delegatedPermissionIds": [SCOPE_TOOLS_INVOKE_ID],
                    },
                ]
            }
        },
    )

    # 4. az-payer-functions-backend (EasyAuth locked exclusively to APIM Managed Identity)
    functions_app = ensure_app(
        graph,
        APP_NAMES["functions"],
        {
            "identifierUris": ["api://az-payer-functions-backend"],
            "api": {"requestedAccessTokenVersion": 2},
            "appRoles": [
                {
                    "id": ROLE_GATEWAY_INVOKE_ID,
                    "allowedMemberTypes": ["Application"],
                    "description": "Allow APIM AI Gateway to invoke backend Azure Functions.",
                    "displayName": "Gateway Invoke",
                    "isEnabled": True,
                    "value": "Gateway.Invoke",
                }
            ],
        },
    )
    functions_sp = ensure_sp(
        graph,
        functions_app["appId"],
        app_role_assignment_required=True,
    )

    if apim_principal_id:
        ensure_app_role_assignment(
            graph,
            principal_id=apim_principal_id,
            resource_sp_id=functions_sp["id"],
            app_role_id=ROLE_GATEWAY_INVOKE_ID,
        )

    return {
        "tenantId": tenant_id,
        "defaultDomain": tenant["defaultDomain"],
        "memberTokenIssuer": f"https://login.microsoftonline.com/{tenant_id}/v2.0",
        "memberTokenAudience": "api://az-payer-tools",
        "agentTokenAudience": "api://az-payer-agent",
        "functionsBackendAudience": "api://az-payer-functions-backend",
        "memberIdClaim": claim_name,
        "agentMemberIdClaim": agent_claim_name,
        "toolsAppId": tools_app["appId"],
        "toolsSpId": tools_sp["id"],
        "agentAppId": agent_app["appId"],
        "agentSpId": agent_sp["id"],
        "uiAppId": ui_app["appId"],
        "functionsBackendClientId": functions_app["appId"],
        "functionsBackendSpId": functions_sp["id"],
        "gatewayInvokeRoleId": ROLE_GATEWAY_INVOKE_ID,
    }


def cleanup_entra(graph: GraphClient) -> list[str]:
    deleted: list[str] = []
    for display_name in APP_NAMES.values():
        app = find_app(graph, display_name)
        if app:
            graph.request("DELETE", f"/applications/{app['id']}")
            deleted.append(display_name)
    return deleted


def merge_outputs(path: Path, data: dict[str, Any]) -> None:
    existing = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    existing.update(data)
    path.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Bootstrap Entra ID apps for az-payer-member-services."
    )
    parser.add_argument("--outputs", type=Path, default=DEFAULT_OUTPUTS)
    parser.add_argument("--assign-apim-principal-id", default="")
    parser.add_argument("--agent-uami-principal-id", default="")
    parser.add_argument("--foundry-project-principal-id", default="")
    parser.add_argument("--hosted-agent-principal-id", default="")
    parser.add_argument("--cleanup", action="store_true", help="Delete the 4 app registrations.")
    args = parser.parse_args()

    graph = GraphClient()
    if args.cleanup:
        deleted = cleanup_entra(graph)
        print(json.dumps({"deletedApps": deleted}, indent=2))
        return

    extra_obo: list[tuple[str, str]] = []
    if args.foundry_project_principal_id:
        extra_obo.append(("foundry-project-obo-fic", args.foundry_project_principal_id))
    if args.hosted_agent_principal_id:
        extra_obo.append(("hosted-agent-obo-fic", args.hosted_agent_principal_id))

    outputs = setup_entra(
        graph,
        apim_principal_id=args.assign_apim_principal_id,
        agent_uami_principal_id=args.agent_uami_principal_id,
        extra_obo_principals=extra_obo,
    )
    merge_outputs(args.outputs, outputs)
    print(json.dumps(outputs, indent=2))


if __name__ == "__main__":
    main()
