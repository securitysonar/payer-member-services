"""Bicep IaC contract tests: assert SSC-03, SSC-07, and SSC-08 invariants in ARM output."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3] / "platforms" / "azure"
MAIN_BICEP = REPO_ROOT / "infra" / "main.bicep"


def _compile_bicep(path: Path) -> dict[str, Any]:
    az = shutil.which("az")
    if not az:
        pytest.skip("az CLI not installed")
    proc = subprocess.run(  # noqa: S603 (fixed az bicep build command on repo file)
        [az, "bicep", "build", "--file", str(path), "--stdout"],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(proc.stdout)


def _walk_resources(template: dict[str, Any]) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    for res in template.get("resources", []):
        found.append(res)
        if res.get("type") == "Microsoft.Resources/deployments":
            nested = res.get("properties", {}).get("template", {})
            found.extend(_walk_resources(nested))
    return found


@pytest.fixture(scope="module")
def arm_resources() -> list[dict[str, Any]]:
    return _walk_resources(_compile_bicep(MAIN_BICEP))


def test_five_isolated_managed_identities(arm_resources: list[dict[str, Any]]):
    identities = [
        r for r in arm_resources if r["type"] == "Microsoft.ManagedIdentity/userAssignedIdentities"
    ]
    assert len(identities) == 5


def test_cosmos_disables_local_auth_and_defines_four_containers(
    arm_resources: list[dict[str, Any]],
):
    accounts = [r for r in arm_resources if r["type"] == "Microsoft.DocumentDB/databaseAccounts"]
    assert len(accounts) == 1
    props = accounts[0]["properties"]
    assert props["disableLocalAuth"] is True
    assert props["disableKeyBasedMetadataWriteAccess"] is True
    assert {"name": "EnableServerless"} in props["capabilities"]

    containers = [
        r
        for r in arm_resources
        if r["type"] == "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers"
    ]
    by_id = {c["properties"]["resource"]["id"]: c["properties"]["resource"] for c in containers}
    assert set(by_id) == {"Members", "Plans", "Claims", "Appeals"}
    assert by_id["Members"]["partitionKey"]["paths"] == ["/memberId"]
    assert by_id["Plans"]["partitionKey"]["paths"] == ["/planId"]
    assert by_id["Claims"]["partitionKey"]["paths"] == ["/memberId"]
    assert by_id["Appeals"]["partitionKey"]["paths"] == ["/memberId"]


def test_cosmos_appeals_role_is_append_only(arm_resources: list[dict[str, Any]]):
    role_defs = [
        r
        for r in arm_resources
        if r["type"] == "Microsoft.DocumentDB/databaseAccounts/sqlRoleDefinitions"
    ]
    by_name = {r["properties"]["roleName"]: r["properties"] for r in role_defs}
    assert "Neptune Container Reader" in by_name
    assert "Neptune Appeals Append Only" in by_name

    appeals_actions = set(by_name["Neptune Appeals Append Only"]["permissions"][0]["dataActions"])
    assert "Microsoft.DocumentDB/databaseAccounts/readMetadata" in appeals_actions
    assert (
        "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/read"
        in appeals_actions
    )
    assert (
        "Microsoft.DocumentDB/databaseAccounts/sqlDatabases/containers/items/create"
        in appeals_actions
    )
    assert not any(
        verb in action
        for action in appeals_actions
        for verb in ("replace", "upsert", "delete")
    )


def test_function_storage_disables_shared_keys(arm_resources: list[dict[str, Any]]):
    storage = [r for r in arm_resources if r["type"] == "Microsoft.Storage/storageAccounts"]
    assert len(storage) == 2  # function host storage + immutable WORM audit storage
    for account in storage:
        props = account["properties"]
        assert props["allowSharedKeyAccess"] is False
        assert props["allowBlobPublicAccess"] is False
        assert props["supportsHttpsTrafficOnly"] is True


def test_function_apps_use_flex_consumption_and_https_only(arm_resources: list[dict[str, Any]]):
    plans = [r for r in arm_resources if r["type"] == "Microsoft.Web/serverfarms"]
    assert len(plans) == 1
    assert plans[0]["sku"] == {"tier": "FlexConsumption", "name": "FC1"}

    sites = [r for r in arm_resources if r["type"] == "Microsoft.Web/sites"]
    assert len(sites) == 1
    props = sites[0]["properties"]
    assert props["httpsOnly"] is True
    assert props["siteConfig"]["ftpsState"] == "Disabled"
    assert props["siteConfig"]["minTlsVersion"] == "1.2"
    assert props["functionAppConfig"]["runtime"] == {"name": "python", "version": "3.12"}
    assert (
        props["functionAppConfig"]["deployment"]["storage"]["authentication"]["type"]
        == "UserAssignedIdentity"
    )


def test_apim_mcp_gateway_and_diagnostics(arm_resources: list[dict[str, Any]]):
    services = [r for r in arm_resources if r["type"] == "Microsoft.ApiManagement/service"]
    assert len(services) == 1
    assert services[0]["sku"]["name"] == "[parameters('apimSku')]"
    assert services[0]["identity"]["type"] == "UserAssigned"

    apis = [r for r in arm_resources if r["type"] == "Microsoft.ApiManagement/service/apis"]
    mcp_apis = [a for a in apis if a["properties"].get("type") == "mcp"]
    assert len(mcp_apis) == 1
    assert mcp_apis[0]["properties"]["path"] == "mcp/member-services"
    assert mcp_apis[0]["properties"]["subscriptionRequired"] is False

    mcp_tools = [
        r for r in arm_resources if r["type"] == "Microsoft.ApiManagement/service/apis/tools"
    ]
    assert len(mcp_tools) == 1  # copy loop over the 4 operations

    diags = [
        r for r in arm_resources if r["type"] == "Microsoft.ApiManagement/service/diagnostics"
    ]
    assert len(diags) == 1
    diag_props = diags[0]["properties"]
    assert diag_props["backend"]["response"]["headers"] == ["x-ms-invocation-id"]
    assert set(diag_props["backend"]["request"]["headers"]) == {
        "x-gateway-request-id",
        "x-audit-oid",
        "x-audit-uti",
    }
    # Never log Authorization or x-member-token headers.
    logged_headers = (
        diag_props["frontend"]["request"]["headers"]
        + diag_props["frontend"]["response"]["headers"]
        + diag_props["backend"]["request"]["headers"]
        + diag_props["backend"]["response"]["headers"]
    )
    assert all(
        h.lower() not in ("authorization", "x-member-token") for h in logged_headers
    )


def test_mcp_inbound_policy_enforces_security_controls():
    policy = (REPO_ROOT / "infra" / "policies" / "mcp-inbound.xml").read_text(encoding="utf-8")
    assert "validate-azure-ad-token" in policy
    assert "Tools.Invoke" in policy
    assert "{{member-id-claim}}" in policy
    assert "{{kill-switch}}" in policy
    # Lifecycle methods explicitly allowed while tools/call uses strict allowlist.
    for method in ("initialize", "notifications/initialized", "ping", "tools/list", "tools/call"):
        assert f'"{method}"' in policy
    for tool in ("list_claims", "get_claim", "get_benefits", "submit_appeal"):
        assert f'"{tool}"' in policy
    # Argument & header sanitization.
    assert 'args.Remove("memberId")' in policy
    assert 'name="x-member-id" exists-action="delete"' in policy
    assert 'name="x-member-token" exists-action="override"' in policy
    # Streaming safety: never read response body in executable policy statements.
    without_comments = re.sub(r"<!--.*?-->", "", policy, flags=re.DOTALL)
    assert "context.Response.Body" not in without_comments


def test_foundry_and_acr_security_controls(arm_resources: list[dict[str, Any]]):
    registries = [r for r in arm_resources if r["type"] == "Microsoft.ContainerRegistry/registries"]
    assert len(registries) == 1
    assert registries[0]["properties"]["adminUserEnabled"] is False

    accounts = [r for r in arm_resources if r["type"] == "Microsoft.CognitiveServices/accounts"]
    assert len(accounts) == 1
    assert accounts[0]["kind"] == "AIServices"
    assert accounts[0]["properties"]["allowProjectManagement"] is True
    assert accounts[0]["properties"]["disableLocalAuth"] is True

    projects = [
        r for r in arm_resources if r["type"] == "Microsoft.CognitiveServices/accounts/projects"
    ]
    assert len(projects) == 1

    deployments = [
        r for r in arm_resources if r["type"] == "Microsoft.CognitiveServices/accounts/deployments"
    ]
    assert len(deployments) == 1
    assert deployments[0]["sku"]["name"] == "GlobalStandard"

    # Agent Dockerfile must run as non-root on port 8088.
    dockerfile = (REPO_ROOT / "agent" / "Dockerfile").read_text(encoding="utf-8")
    assert "USER appuser" in dockerfile
    assert "EXPOSE 8088" in dockerfile


def test_immutable_worm_audit_controls(arm_resources: list[dict[str, Any]]):
    worm = [
        r
        for r in arm_resources
        if r["type"]
        == "Microsoft.Storage/storageAccounts/blobServices/containers/immutabilityPolicies"
    ]
    assert len(worm) == 1  # copy loop over the two insights-logs-* containers
    assert worm[0]["properties"]["allowProtectedAppendWrites"] is True

    diag_settings = [
        r for r in arm_resources if r["type"] == "Microsoft.Insights/diagnosticSettings"
    ]
    assert len(diag_settings) == 1
    logs = diag_settings[0]["properties"]["logs"]
    enabled = {entry["category"] for entry in logs if entry.get("enabled")}
    assert enabled == {"GatewayLogs", "GatewayMCPLogs"}

    # Dedicated operational + immutable audit Log Analytics workspaces (strict separation).
    workspaces = [
        r for r in arm_resources if r["type"] == "Microsoft.OperationalInsights/workspaces"
    ]
    assert len(workspaces) == 2



