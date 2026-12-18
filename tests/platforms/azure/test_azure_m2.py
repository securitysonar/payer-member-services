"""M2 unit tests: Entra ID bootstrap, synthetic members, and Function App packaging."""

from __future__ import annotations

import sys
import uuid
import zipfile
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3] / "platforms" / "azure"
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import create_test_members  # noqa: E402
import package_functions  # noqa: E402
import setup_entra  # noqa: E402


class FakeGraphClient:
    """In-memory stand-in for Microsoft Graph v1.0 endpoints used by M2 scripts."""

    def __init__(self) -> None:
        self.tenant_id = "11111111-2222-3333-4444-555555555555"
        self.domain = "contoso.example"
        self.apps: dict[str, dict[str, Any]] = {}
        self.sps: dict[str, dict[str, Any]] = {}
        self.extensions: dict[str, list[dict[str, Any]]] = {}
        self.role_assignments: dict[str, list[dict[str, Any]]] = {}
        self.fics: dict[str, list[dict[str, Any]]] = {}
        self.users: dict[str, dict[str, Any]] = {}

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body = json_body or {}
        if method == "GET" and path == "/organization":
            return {
                "value": [
                    {
                        "id": self.tenant_id,
                        "verifiedDomains": [{"name": self.domain, "isDefault": True}],
                    }
                ]
            }

        if path == "/applications" and method == "GET":
            filt = (params or {}).get("$filter", "")
            name = filt.split("'")[1]
            return {"value": [a for a in self.apps.values() if a["displayName"] == name]}

        if path == "/applications" and method == "POST":
            obj_id = str(uuid.uuid4())
            app_id = str(uuid.uuid4())
            app = {"id": obj_id, "appId": app_id, **body}
            self.apps[obj_id] = app
            return dict(app)

        if path.startswith("/applications/") and path.count("/") == 2:
            obj_id = path.split("/")[2]
            if method == "GET":
                return dict(self.apps[obj_id])
            if method == "PATCH":
                self.apps[obj_id].update(body)
                return {}
            if method == "DELETE":
                self.apps.pop(obj_id, None)
                return {}

        if path.endswith("/extensionProperties"):
            obj_id = path.split("/")[2]
            if method == "GET":
                return {"value": list(self.extensions.get(obj_id, []))}
            if method == "POST":
                app_id = self.apps[obj_id]["appId"]
                ext_name = setup_entra.extension_claim_name(app_id, body["name"])
                item = {"name": ext_name, **body}
                self.extensions.setdefault(obj_id, []).append(item)
                return item

        if path.endswith("/federatedIdentityCredentials"):
            obj_id = path.split("/")[2]
            if method == "GET":
                return {"value": list(self.fics.get(obj_id, []))}
            if method == "POST":
                self.fics.setdefault(obj_id, []).append(body)
                return body

        if path == "/servicePrincipals" and method == "GET":
            filt = (params or {}).get("$filter", "")
            app_id = filt.split("'")[1]
            return {"value": [s for s in self.sps.values() if s["appId"] == app_id]}

        if path == "/servicePrincipals" and method == "POST":
            sp_id = str(uuid.uuid4())
            sp = {"id": sp_id, "appRoleAssignmentRequired": False, **body}
            self.sps[sp_id] = sp
            return dict(sp)

        if path.startswith("/servicePrincipals/") and path.count("/") == 2 and method == "PATCH":
            sp_id = path.split("/")[2]
            self.sps[sp_id].update(body)
            return {}

        if path.endswith("/appRoleAssignedTo"):
            sp_id = path.split("/")[2]
            if method == "GET":
                return {"value": list(self.role_assignments.get(sp_id, []))}
            if method == "POST":
                self.role_assignments.setdefault(sp_id, []).append(body)
                return body

        if path == "/users" and method == "GET":
            filt = (params or {}).get("$filter", "")
            upn = filt.split("'")[1]
            return {"value": [u for u in self.users.values() if u["userPrincipalName"] == upn]}

        if path == "/users" and method == "POST":
            uid = str(uuid.uuid4())
            user = {"id": uid, **body}
            self.users[uid] = user
            return dict(user)

        if path.startswith("/users/") and method == "PATCH":
            uid = path.split("/")[2]
            self.users[uid].update(body)
            return {}

        if path.startswith("/users/") and method == "DELETE":
            uid = path.split("/")[2]
            self.users.pop(uid, None)
            return {}

        raise AssertionError(f"Unhandled Graph call: {method} {path}")


def test_setup_entra_creates_four_apps_and_is_idempotent():
    graph = FakeGraphClient()
    apim_oid = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    agent_uami_oid = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

    first = setup_entra.setup_entra(
        graph,
        apim_principal_id=apim_oid,
        agent_uami_principal_id=agent_uami_oid,
    )
    second = setup_entra.setup_entra(
        graph,
        apim_principal_id=apim_oid,
        agent_uami_principal_id=agent_uami_oid,
    )

    assert len(graph.apps) == 4
    assert first["toolsAppId"] == second["toolsAppId"]
    assert first["memberIdClaim"] == setup_entra.extension_claim_name(first["toolsAppId"])
    assert first["memberIdClaim"].startswith("extension_")
    assert first["memberIdClaim"].endswith("_member_id")

    # Functions backend SP enforces appRoleAssignmentRequired and grants Gateway.Invoke to APIM.
    fn_sp = graph.sps[first["functionsBackendSpId"]]
    assert fn_sp["appRoleAssignmentRequired"] is True
    assignments = graph.role_assignments[fn_sp["id"]]
    assert len(assignments) == 1
    assert assignments[0]["principalId"] == apim_oid
    assert assignments[0]["appRoleId"] == setup_entra.ROLE_GATEWAY_INVOKE_ID

    # Optional claim attached to both tools-api and agent-api accessToken manifests
    # (each app owns its own member_id extension so Entra v2.0 emits extn.member_id).
    by_name = {a["displayName"]: a for a in graph.apps.values()}
    tools_opt = by_name["az-payer-tools-api"]["optionalClaims"]["accessToken"]
    agent_opt = by_name["az-payer-agent-api"]["optionalClaims"]["accessToken"]
    assert tools_opt[0]["name"] == first["memberIdClaim"]
    assert tools_opt[0]["source"] == "user"
    assert agent_opt[0]["name"] == first["agentMemberIdClaim"]
    assert agent_opt[0]["source"] == "user"

    # Secretless UAMI federated credential registered once.
    agent_obj_id = by_name["az-payer-agent-api"]["id"]
    assert len(graph.fics[agent_obj_id]) == 1
    assert graph.fics[agent_obj_id][0]["subject"] == agent_uami_oid

    # Cleanup removes all 4 app registrations.
    deleted = setup_entra.cleanup_entra(graph)
    assert len(deleted) == 4
    assert graph.apps == {}


def test_create_test_members_sets_claims_and_cleans_up():
    graph = FakeGraphClient()
    claim = "extension_abcd1234_member_id"
    users = create_test_members.ensure_test_members(
        graph,
        domain="contoso.example",
        claim_name=claim,
        password="SyntheticPassword123!",
    )
    assert len(users) == 4
    by_upn = {u["userPrincipalName"]: u for u in graph.users.values()}
    assert by_upn["test-member-a@contoso.example"][claim] == "M1001"
    assert by_upn["test-member-b@contoso.example"][claim] == "M1002"
    assert by_upn["test-member-c@contoso.example"][claim] == "M1003"
    assert claim not in by_upn["test-member-noclaim@contoso.example"]

    # Re-running is idempotent (no duplicate users).
    create_test_members.ensure_test_members(
        graph,
        domain="contoso.example",
        claim_name=claim,
        password="SyntheticPassword456!",
    )
    assert len(graph.users) == 4

    deleted = create_test_members.cleanup_test_members(graph, domain="contoso.example")
    assert len(deleted) == 4
    assert graph.users == {}


@pytest.mark.parametrize("app_name", package_functions.APPS)
def test_package_functions_isolates_each_app_bundle(tmp_path: Path, app_name: str):
    zip_path = package_functions.build_zip(app_name, tmp_path)
    with zipfile.ZipFile(zip_path) as zf:
        names = set(zf.namelist())
    assert {"function_app.py", "host.json", "requirements.txt"}.issubset(names)
    assert f"{app_name}/handlers.py" in names
    assert "shared/member_token.py" in names
    assert "shared/gateway_identity.py" in names
    # Other apps' handlers must NOT be bundled into this Function App's zip.
    for other in package_functions.APPS:
        if other != app_name:
            assert f"{other}/handlers.py" not in names
