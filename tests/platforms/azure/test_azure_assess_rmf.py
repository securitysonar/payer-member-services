# ruff: noqa: E501
"""The Azure assessor's findings must follow what it read from Azure, never assumed values."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "platforms" / "azure" / "scripts"))

import assess_rmf  # noqa: E402

SUB = "aaaaaaaa-1111-2222-3333-444444444444"
TENANT = "bbbbbbbb-1111-2222-3333-444444444444"
FNS = ["func-claims", "func-benefits", "func-appeals"]
POLICY = (
    '<policies><inbound>'
    '<when condition="@(&quot;{{kill-switch}}&quot;.Equals(&quot;true&quot;))"><set-status code="503" /></when>'
    '<validate-azure-ad-token tenant-id="t"><value>Tools.Invoke</value></validate-azure-ad-token>'
    '<set-variable name="verified-member-id" value="x" />'
    'var allowedTools = new HashSet<string> { "list_claims", "get_claim", "get_benefits", "submit_appeal" };'
    'args.Remove("memberId"); <set-header name="x-member-id" exists-action="delete" />'
    '<set-status code="403" reason="Forbidden" />'
    '</inbound></policies>'
)


def good_state() -> dict[str, Any]:
    """Collected state for a deployment where every automated check should pass."""
    return {
        "sub_id": SUB, "tenant_id": TENANT, "rg": "rg-test", "agent_name": "agent", "agent_ver": "3",
        "resources": [
            {"type": "Microsoft.CognitiveServices/accounts"},
            {"type": "Microsoft.CognitiveServices/accounts/projects"},
            {"type": "Microsoft.ApiManagement/service"},
            *[{"type": "Microsoft.Web/sites"} for _ in FNS],
            {"type": "Microsoft.DocumentDB/databaseAccounts"},
            {"type": "Microsoft.KeyVault/vaults"},
        ],
        "hosted_agent": {
            "status": "active",
            "instance_identity": {"principal_id": "pid-instance"},
            "definition": {
                "container_configuration": {"image": "acr.io/agent@sha256:abc"},
                "environment_variables": {"NEPTUNE_OBO_CLIENT_ID": "app", "MEMBER_TOKEN_AUDIENCE": "api://x"},
            },
        },
        "agents": {"data": [{"name": "agent"}]},
        "memory_stores": {"data": []},
        "foundry_acct": {"location": "eastus2", "properties": {
            "disableLocalAuth": True, "publicNetworkAccess": "Disabled",
            "privateEndpointConnections": [{"id": "pe1"}], "networkInjections": [{"scenario": "agent", "subnetArmId": "/sub/x"}]}},
        "model_dep": {"properties": {"raiPolicyName": "neptune-shields"}},
        "rai_policy_name": "neptune-shields",
        "rai_policy": {"properties": {"contentFilters": [
            {"name": "Jailbreak", "enabled": True, "blocking": True, "source": "Prompt"},
            {"name": "Indirect Attack", "enabled": True, "blocking": True, "source": "Prompt"},
            {"name": "PII", "enabled": True, "blocking": True, "source": "Completion"},
        ]}},
        "acr": {"adminUserEnabled": False},
        "kv": {"properties": {"enableRbacAuthorization": True}},
        "apim": {"id": "/apim", "provisioningState": "Succeeded", "publicNetworkAccess": "Disabled"},
        "apim_policy_raw": json.dumps({"properties": {"value": POLICY}}),
        "kill_switch": {"properties": {"value": "false"}},
        "apim_diags": [{"logs": [{"category": "GatewayLogs", "enabled": True}, {"category": "GatewayMCPLogs", "enabled": True}]}],
        "cosmos": {"disableLocalAuth": True, "publicNetworkAccess": "Disabled"},
        "audit_st": {"allowSharedKeyAccess": False},
        "worm_gw": {"state": "Locked", "allowProtectedAppendWrites": True, "immutabilityPeriodSinceCreationInDays": 365},
        "fn_apps": {n: {"state": "Running", "publicNetworkAccess": "Disabled"} for n in FNS},
        "fn_auth": {n: {"enabled": True} for n in FNS},
        "role_assignments": [{"principalId": "pid-instance", "roleDefinitionName": "Cognitive Services User", "scope": "/foundry"}],
        "agent_uami_principal_id": "pid-uami",
        "audit_storage_name": "staudit",
        "names": {"apim": "apim", "foundry": "foundry", "cosmos": "cosmos", "functions": FNS,
                  "model_deployment": "gpt", "key_vault": "kv"},
        "errors": {},
        "collect_s": 0.1,
    }


def findings(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {f["id"]: f for d in report["domains"].values() for f in d["findings"]}


def controls(report: dict[str, Any]) -> dict[str, str]:
    return {c["id"]: c["status"] for c in report["controls"]}


def test_good_state_passes_every_automated_finding() -> None:
    report = assess_rmf.evaluate(good_state())
    bad = {k: (f["status"], f["evidence"]) for k, f in findings(report).items() if f["status"] != "pass"}
    assert bad == {}
    c = controls(report)
    assert c["SSC-04"] == "needs_code_review"
    assert c["SSC-09"] == c["SSC-12"] == "not_assessed"
    assert report["collection_errors"] == {}


def test_raw_xml_policy_with_entity_encoded_attributes() -> None:
    """APIM returns raw XML with a BOM; quotes inside attribute values arrive as &quot;."""
    s = good_state()
    encoded = POLICY.replace('{ "list_claims", "get_claim", "get_benefits", "submit_appeal" }',
                             "{&#xA; &quot;list_claims&quot;, &quot;get_claim&quot;, &quot;get_benefits&quot;, &quot;submit_appeal&quot; }")
    s["apim_policy_raw"] = "\ufeff" + encoded
    f = findings(assess_rmf.evaluate(s))
    assert f["gateway-policy-rules-provisioned"]["status"] == "pass", f["gateway-policy-rules-provisioned"]["evidence"]
    assert f["gateway-inbound-auth-enforced"]["status"] == "pass"


def test_builtin_default_policy_without_indirect_attack_fails_shields() -> None:
    s = good_state()
    s["rai_policy_name"] = "Microsoft.DefaultV2"
    s["rai_policy"] = {"name": "Microsoft.DefaultV2", "properties": {"type": "SystemManaged", "contentFilters": [
        {"name": "Jailbreak", "enabled": True, "blocking": True, "source": "Prompt"},
        {"name": "Hate", "enabled": True, "blocking": True, "source": "Prompt"},
    ]}}
    f = findings(assess_rmf.evaluate(s))
    assert f["foundry-content-safety-prompt-shields"]["status"] == "fail"
    assert f["foundry-content-safety-pii-protection"]["status"] == "warn"


def test_ids_redacted() -> None:
    text = json.dumps(assess_rmf.evaluate(good_state()))
    assert SUB not in text and TENANT not in text
    assert assess_rmf.SUB_PLACEHOLDER in text


@pytest.mark.parametrize(("mutate", "finding", "status"), [
    (lambda s: s["hosted_agent"]["definition"]["container_configuration"].update(image="acr.io/agent:latest"),
     "hosted-agent-immutable-image-digests", "fail"),
    (lambda s: s["cosmos"].update(disableLocalAuth=False), "hosted-agent-zero-raw-env-secrets", "fail"),
    (lambda s: s["kv"]["properties"].update(enableRbacAuthorization=False), "hosted-agent-zero-raw-env-secrets", "fail"),
    (lambda s: s["hosted_agent"]["definition"]["environment_variables"].update(DB_PASSWORD="x"),
     "hosted-agent-zero-raw-env-secrets", "fail"),
    (lambda s: s["role_assignments"].append({"principalId": "pid-uami", "roleDefinitionName": "Contributor", "scope": "/rg"}),
     "rbac-execution-identities-least-privilege", "fail"),
    (lambda s: s["fn_auth"]["func-appeals"].update(enabled=False), "user-id-delegation-restricted", "fail"),
    (lambda s: s.update(apim_policy_raw=json.dumps({"properties": {"value": POLICY.replace('"submit_appeal"', "")}})),
     "gateway-policy-rules-provisioned", "fail"),
    (lambda s: s.update(apim_policy_raw=json.dumps({"properties": {"value": POLICY.replace('code="403"', "")}})),
     "gateway-policy-enforce-mode", "fail"),
    (lambda s: s["foundry_acct"]["properties"].update(publicNetworkAccess="Enabled"), "runtime-reachable-only-via-gateway", "warn"),
    (lambda s: s["foundry_acct"]["properties"].update(publicNetworkAccess="Enabled"), "runtime-vnet-isolation", "fail"),
    (lambda s: s["foundry_acct"]["properties"].pop("networkInjections"), "runtime-no-general-egress", "fail"),
    (lambda s: s.update(memory_stores={"data": [{"name": "mem1"}]}), "memory-stores-inventory", "warn"),
    (lambda s: s["rai_policy"]["properties"]["contentFilters"][0].update(blocking=False),
     "foundry-content-safety-prompt-shields", "fail"),
    (lambda s: s["rai_policy"]["properties"]["contentFilters"].pop(2), "foundry-content-safety-pii-protection", "warn"),
    (lambda s: s["worm_gw"].update(state="Unlocked"), "apim-worm-immutable-audit-enabled", "warn"),
    (lambda s: s["worm_gw"].update(allowProtectedAppendWrites=False), "apim-worm-immutable-audit-enabled", "fail"),
    (lambda s: s["role_assignments"].append({"principalId": "pid-instance", "roleDefinitionName": "Reader", "scope": "/x/staudit"}),
     "execution-identity-cannot-write-audit-sink", "fail"),
    (lambda s: s["apim_diags"][0]["logs"].pop(1), "gateway-data-events-logged", "fail"),
    (lambda s: s.update(apim_policy_raw=json.dumps({"properties": {"value": POLICY.replace("{{kill-switch}}", "")}})),
     "killswitch-deterministic-apim-gate", "fail"),
    (lambda s: s["fn_apps"]["func-claims"].update(state="Stopped"), "foundry-control-plane-health", "fail"),
])
def test_finding_follows_state(mutate: Any, finding: str, status: str) -> None:
    s = good_state()
    mutate(s)
    f = findings(assess_rmf.evaluate(s))[finding]
    assert f["status"] == status, f["evidence"]


@pytest.mark.parametrize(("key", "finding"), [
    ("worm_gw", "apim-worm-immutable-audit-enabled"),
    ("rai_policy", "foundry-content-safety-prompt-shields"),
    ("memory_stores", "memory-stores-inventory"),
    ("role_assignments", "rbac-execution-identities-least-privilege"),
    ("apim_policy_raw", "gateway-policy-engine-attached"),
])
def test_unread_input_is_not_assessed_not_assumed(key: str, finding: str) -> None:
    s = good_state()
    s[key] = None
    s["errors"][key if key != "apim_policy_raw" else "apim_policy"] = "AuthorizationFailed"
    report = assess_rmf.evaluate(s)
    f = findings(report)[finding]
    assert f["status"] == "not_assessed"
    assert "AuthorizationFailed" in f["evidence"]


def test_control_with_only_unread_findings_is_not_assessed() -> None:
    s = good_state()
    s["worm_gw"] = None
    s["apim_diags"] = None
    s["role_assignments"] = None
    s["errors"].update(worm_gw="e", apim_diags="e", role_assignments="e")
    assert controls(assess_rmf.evaluate(s))["SSC-14"] == "not_assessed"


def test_collect_records_errors_and_keeps_going() -> None:
    outputs = {"tenantId": TENANT, "foundryProjectEndpoint": "https://p/api/projects/x", "apimName": "apim",
               "foundryAccountName": "foundry", "claimsFunctionAppName": "c", "benefitsFunctionAppName": "b",
               "appealsFunctionAppName": "a", "modelDeploymentName": "gpt", "acrName": "acr", "keyVaultName": "kv",
               "cosmosAccountName": "cosmos", "auditStorageAccountName": "st"}

    def az_json(*args: str) -> Any:
        if args[:2] == ("account", "show"):
            return {"id": SUB}
        raise assess_rmf.AzError("AuthorizationFailed")

    def az_text(*args: str) -> str:
        raise assess_rmf.AzError("AuthorizationFailed")

    s = assess_rmf.collect(outputs, "rg", az_json=az_json, az_text=az_text)
    assert "resources" in s["errors"] and "apim_policy" in s["errors"] and "rai_policy" in s["errors"]
    report = assess_rmf.evaluate(s)
    statuses = {f["status"] for f in findings(report).values()}
    assert statuses == {"not_assessed"}
    assert set(controls(report).values()) == {"not_assessed"}


def test_good_state_is_not_mutated() -> None:
    s = good_state()
    before = copy.deepcopy(s)
    assess_rmf.evaluate(s)
    assert s == before


def test_ssc07_proof_redacts_subscription_and_tenant() -> None:
    pytest.importorskip("msal")
    pytest.importorskip("azure.identity")
    import prove_ssc07

    text = json.dumps({"id": f"/subscriptions/{SUB}/resourceGroups/rg", "issuer": f"https://login.microsoftonline.com/{TENANT}/v2.0"})
    out = prove_ssc07.redact(text, TENANT)
    assert SUB not in out and TENANT not in out
    assert prove_ssc07.SUB_PLACEHOLDER in out and prove_ssc07.TENANT_PLACEHOLDER in out
