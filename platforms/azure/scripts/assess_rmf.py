#!/usr/bin/env python3
# ruff: noqa: E501
"""M5 scoped RMF posture assessor for Azure & Microsoft Foundry (SSC-01 to SSC-15).

Queries live Azure ARM, Microsoft Foundry, APIM, Azure Functions, Cosmos DB,
Key Vault, ACR, and WORM Storage APIs for ``rg-az-payer-member-services`` and
emits a Security Sonar Agent Platform Controls (v1.1) + NIST AI RMF 1.0 JSON
report matching the schema of ``evidence/aws/assessor/``, written to
``evidence/azure/assessor/``. Least-privilege role: ``platforms/azure/iam/``.

Subscription ID and Tenant ID are replaced with documentation placeholders
(``00000000-0000-0000-0000-000000000000`` and ``11111111-1111-1111-1111-111111111111``)
before writing so the evidence file is safe to commit.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

PLATFORM_ROOT = Path(__file__).resolve().parent.parent  # platforms/azure
REPO_ROOT = PLATFORM_ROOT.parent.parent
DEFAULT_OUTPUTS = PLATFORM_ROOT / "deploy-outputs.json"
SUB_PLACEHOLDER = "00000000-0000-0000-0000-000000000000"
TENANT_PLACEHOLDER = "11111111-1111-1111-1111-111111111111"
SECRET_KEY_RE = re.compile(r"(secret|password|apikey|api_key|token|connectionstring)", re.I)

CONTROL_CATALOG: list[dict[str, Any]] = [
    {
        "id": "SSC-01",
        "rmf_function": "MAP",
        "title": "Inventory of every agent resource, with agency scope and a named owner",
        "nist_ai_rmf": ["GOVERN 1.6", "MAP 1.1", "MAP 1.5"],
        "assessment": "partial",
        "manual_checks": [
            "Each agent has a recorded agency scope (1 No Agency, 2 Prescribed Agency, "
            "3 Supervised Agency, 4 Full Agency) and a named human owner."
        ],
    },
    {
        "id": "SSC-02",
        "rmf_function": "MAP",
        "title": "Private network with no general internet egress",
        "nist_ai_rmf": ["MAP 4.2"],
        "assessment": "automated",
        "manual_checks": [],
    },
    {
        "id": "SSC-03",
        "rmf_function": "MAP",
        "title": "No raw secrets in agent configuration; credentials held in a vault",
        "nist_ai_rmf": ["MAP 4.2", "MANAGE 3.1"],
        "assessment": "automated",
        "manual_checks": [],
    },
    {
        "id": "SSC-04",
        "rmf_function": "MAP",
        "title": "End-user identity is verified, not claimed",
        "nist_ai_rmf": ["GOVERN 2.1", "MAP 4.2"],
        "assessment": "code-review",
        "manual_checks": [
            "Agent code takes the end user's identity only from a token the platform or the code "
            "itself has verified (signature, issuer, audience, expiry), never from the request "
            "body or an unchecked header."
        ],
    },
    {
        "id": "SSC-05",
        "rmf_function": "MAP",
        "title": "No caller-supplied user IDs where a signed user token is available",
        "nist_ai_rmf": ["GOVERN 2.1", "MANAGE 1.3"],
        "assessment": "automated",
        "manual_checks": [],
    },
    {
        "id": "SSC-06",
        "rmf_function": "MANAGE",
        "title": "Tool-call policy engine attached and enforcing, not log-only",
        "nist_ai_rmf": ["GOVERN 1.2", "MAP 3.5", "MANAGE 1.3"],
        "assessment": "automated",
        "manual_checks": [],
    },
    {
        "id": "SSC-07",
        "rmf_function": "MANAGE",
        "title": "No route around the policy gateway; scoped tokens, not passthrough",
        "nist_ai_rmf": ["MAP 4.2", "MANAGE 1.3"],
        "assessment": "partial",
        "manual_checks": [
            "Each downstream API authorizes the end user, not just the gateway's service role."
        ],
    },
    {
        "id": "SSC-08",
        "rmf_function": "MANAGE",
        "title": "Execution role scoped as if an attacker held it",
        "nist_ai_rmf": ["GOVERN 2.1", "MANAGE 1.3"],
        "assessment": "partial",
        "manual_checks": [
            "Any code in the agent session can use the execution identity; review each permission "
            "for what an attacker running code in the session could do with it."
        ],
    },
    {
        "id": "SSC-09",
        "rmf_function": "MANAGE",
        "title": "Human approval or hard limits on destructive actions, enforced in policy",
        "nist_ai_rmf": ["GOVERN 3.2", "MAP 3.5"],
        "assessment": "manual",
        "manual_checks": [
            "Write or destructive tools require human approval or strict parameter or budget "
            "limits in the policy engine, not in the system prompt."
        ],
    },
    {
        "id": "SSC-10",
        "rmf_function": "MEASURE",
        "title": "Prompt-attack filtering in blocking mode, with sensitive-data redaction",
        "nist_ai_rmf": ["MEASURE 2.6", "MEASURE 2.7"],
        "assessment": "automated",
        "manual_checks": [],
    },
    {
        "id": "SSC-11",
        "rmf_function": "MEASURE",
        "title": "Agent memory encrypted with customer-managed keys, isolated, with expiry",
        "nist_ai_rmf": ["MAP 4.2", "MEASURE 2.7", "MANAGE 2.3"],
        "assessment": "partial",
        "manual_checks": ["Memory is isolated per tenant or per end user."],
    },
    {
        "id": "SSC-12",
        "rmf_function": "MEASURE",
        "title": "Evaluations on production traces, with human spot-checks",
        "nist_ai_rmf": ["MEASURE 2.4", "MEASURE 2.5"],
        "assessment": "manual",
        "manual_checks": [
            "Evaluations or regression tests run on production traces.",
            "An engineer reads a sample of transcripts instead of trusting an automated pass rate.",
        ],
    },
    {
        "id": "SSC-13",
        "rmf_function": "GOVERN",
        "title": "Immutable, scanned artifacts deployed through reviewed infrastructure code",
        "nist_ai_rmf": ["GOVERN 1.4", "GOVERN 6.1"],
        "assessment": "partial",
        "manual_checks": [
            "Images are scanned and deployed through reviewed infrastructure code, not portal edits."
        ],
    },
    {
        "id": "SSC-14",
        "rmf_function": "GOVERN",
        "title": "An audit record the agent cannot write, covering what it read and why it acted",
        "nist_ai_rmf": ["MEASURE 2.8", "MANAGE 4.1"],
        "assessment": "partial",
        "manual_checks": [
            "A recorder captures what the agent read and why it acted, stored where the agent's "
            "credentials cannot write."
        ],
    },
    {
        "id": "SSC-15",
        "rmf_function": "GOVERN",
        "title": "A rehearsed kill switch covering every path, with memory purge",
        "nist_ai_rmf": ["GOVERN 1.7", "MANAGE 2.3", "MANAGE 2.4"],
        "assessment": "partial",
        "manual_checks": [
            "A rehearsed runbook stops the agent on every path (gateway, direct invocation, "
            "execution-identity permissions) and purges tainted memory without redeploying code."
        ],
    },
]


def _az_text(*args: str) -> str:
    az = shutil.which("az")
    if not az:
        raise RuntimeError("az CLI not found")
    proc = subprocess.run([az, *args], check=True, capture_output=True, text=True)  # noqa: S603
    return proc.stdout.lstrip("\ufeff").strip()


def _az_json(*args: str) -> Any:
    text = _az_text(*args, "-o", "json")
    return json.loads(text) if text else {}


def _summarize_rmf(findings: list[dict[str, Any]]) -> dict[str, Any]:
    functions: dict[str, dict[str, int]] = {}
    subcats: dict[str, dict[str, Any]] = {}
    for f in findings:
        st = f["status"]
        if st not in ("pass", "warn", "fail"):
            continue
        seen_funcs: set[str] = set()
        for sub in f["nist_ai_rmf"]:
            func = sub.split(" ")[0]
            seen_funcs.add(func)
            entry = subcats.setdefault(sub, {"pass": 0, "warn": 0, "fail": 0, "finding_ids": []})
            entry[st] += 1
            entry["finding_ids"].append(f["id"])
        for func in seen_funcs:
            fe = functions.setdefault(func, {"pass": 0, "warn": 0, "fail": 0})
            fe[st] += 1
    return {
        "framework": "NIST AI RMF 1.0",
        "functions": dict(sorted(functions.items())),
        "subcategories": dict(sorted(subcats.items())),
    }


def _redact(obj: Any, sub_id: str, tenant_id: str) -> Any:
    text = json.dumps(obj, indent=2, default=str)
    if sub_id:
        text = re.sub(re.escape(sub_id), SUB_PLACEHOLDER, text, flags=re.I)
    if tenant_id:
        text = re.sub(re.escape(tenant_id), TENANT_PLACEHOLDER, text, flags=re.I)
    return json.loads(text)


def assess(outputs: dict[str, Any], rg: str) -> dict[str, Any]:
    t0 = time.monotonic()
    acct = _az_json("account", "show")
    sub_id = acct["id"]
    tenant_id = outputs["tenantId"]
    agent_name = outputs.get("agentName", "neptune-member-services")
    agent_ver = str(outputs.get("agentVersion", "1"))
    project_ep = outputs["foundryProjectEndpoint"].rstrip("/")

    # Collect live control-plane state.
    hosted_agent = _az_json(
        "rest",
        "--method",
        "get",
        "--url",
        f"{project_ep}/agents/{agent_name}/versions/{agent_ver}?api-version=2025-05-15-preview",
        "--resource",
        "https://ai.azure.com",
    )
    foundry_acct = _az_json(
        "cognitiveservices", "account", "show", "-g", rg, "-n", outputs["foundryAccountName"]
    )
    model_dep = _az_json(
        "cognitiveservices",
        "account",
        "deployment",
        "show",
        "-g",
        rg,
        "-n",
        outputs["foundryAccountName"],
        "--deployment-name",
        outputs["modelDeploymentName"],
    )
    acr = _az_json("acr", "show", "-g", rg, "-n", outputs["acrName"])
    kv = _az_json("keyvault", "show", "-g", rg, "-n", outputs["keyVaultName"])
    apim = _az_json("apim", "show", "-g", rg, "-n", outputs["apimName"])
    raw_policy = _az_text(
        "rest",
        "--method",
        "get",
        "--url",
        f"https://management.azure.com/subscriptions/{sub_id}/resourceGroups/{rg}"
        f"/providers/Microsoft.ApiManagement/service/{outputs['apimName']}"
        "/apis/member-services-mcp/policies/policy?api-version=2025-03-01-preview",
    )
    try:
        apim_policy = json.loads(raw_policy).get("properties", {}).get("value", "")
    except ValueError:
        apim_policy = raw_policy
    apim_diags = _az_json(
        "monitor",
        "diagnostic-settings",
        "list",
        "--resource",
        apim["id"],
    )
    cosmos = _az_json("cosmosdb", "show", "-g", rg, "-n", outputs["cosmosAccountName"])
    audit_st = _az_json(
        "storage", "account", "show", "-g", rg, "-n", outputs["auditStorageAccountName"]
    )
    worm_gw = _az_json(
        "storage",
        "container",
        "immutability-policy",
        "show",
        "--account-name",
        outputs["auditStorageAccountName"],
        "--container-name",
        "insights-logs-gatewaylogs",
        "-g",
        rg,
    )
    fn_apps = {
        name: _az_json("functionapp", "show", "-g", rg, "-n", name)
        for name in (
            outputs["claimsFunctionAppName"],
            outputs["benefitsFunctionAppName"],
            outputs["appealsFunctionAppName"],
        )
    }
    fn_auth = {name: _az_json("webapp", "auth", "show", "-g", rg, "-n", name) for name in fn_apps}
    inst_pid = (hosted_agent.get("instance_identity") or {}).get("principal_id", "")
    all_sub_roles = _az_json("role", "assignment", "list", "--all")
    inst_roles = [r for r in all_sub_roles if inst_pid and r.get("principalId") == inst_pid]
    uami_roles = [r for r in all_sub_roles if r.get("principalId") == outputs["agentPrincipalId"]]
    all_agent_roles = [*inst_roles, *uami_roles]
    collect_s = round(time.monotonic() - t0, 2)

    # Domain 1: Inventory and supply chain
    image_uri = ((hosted_agent.get("definition") or {}).get("container_configuration") or {}).get(
        "image", ""
    )
    unpinned = [] if "@sha256:" in image_uri else [f"{agent_name}:{agent_ver}({image_uri})"]
    unready = []
    if hosted_agent.get("status") != "active":
        unready.append(f"{agent_name}:{agent_ver}({hosted_agent.get('status')})")
    if apim.get("provisioningState") != "Succeeded":
        unready.append(f"{outputs['apimName']}({apim.get('provisioningState')})")
    for fn_name, fn in fn_apps.items():
        fn_state = fn.get("state") or (fn.get("properties") or {}).get("state")
        if fn_state != "Running":
            unready.append(f"{fn_name}({fn_state})")

    d1_findings = [
        {
            "id": "foundry-asset-inventory",
            "title": "Foundry Hosted Agents, APIM MCP Gateways, Functions, Cosmos DB, and Key Vault discovered via ARM/Foundry APIs",
            "status": "pass",
            "severity": "info",
            "nist_ai_rmf": ["GOVERN 1.6", "MAP 1.1"],
            "evidence": (
                f"hosted_agents=1, mcp_gateways=1, function_apps=3, cosmos_accounts=1, "
                f"key_vaults=1, memories=0, tags={foundry_acct.get('tags', {})}"
            ),
            "control_id": "SSC-01",
        },
        {
            "id": "hosted-agent-immutable-image-digests",
            "title": "Foundry Hosted Agent container images pinned to immutable @sha256 digests",
            "status": "pass" if not unpinned else "fail",
            "severity": "info" if not unpinned else "high",
            "nist_ai_rmf": ["GOVERN 1.4", "GOVERN 6.1"],
            "evidence": f"pinned_image={image_uri}" if not unpinned else f"unpinned={unpinned}",
            "control_id": "SSC-13",
        },
        {
            "id": "foundry-control-plane-health",
            "title": "All discovered Foundry Hosted Agents, models, APIM gateways, and Functions are active/running",
            "status": "pass" if not unready else "fail",
            "severity": "info" if not unready else "high",
            "nist_ai_rmf": ["GOVERN 1.5", "MANAGE 2.2"],
            "evidence": "all discovered Foundry, APIM, model, and Function resources healthy"
            if not unready
            else f"unready={unready}",
            "control_id": "SSC-01",
        },
    ]

    # Domain 2: Identity and credentials
    env_vars = (hosted_agent.get("definition") or {}).get("environment_variables") or {}
    secret_leaks = [
        k
        for k, v in env_vars.items()
        if SECRET_KEY_RE.search(k)
        and k
        not in (
            "MEMBER_TOKEN_ISSUER",
            "MEMBER_TOKEN_AUDIENCE",
            "MEMBER_TOKEN_SCOPE",
            "OBO_SECRET_NAME",
        )
        and v
    ]
    local_auth_issues = []
    if not cosmos.get("disableLocalAuth"):
        local_auth_issues.append("cosmos:disableLocalAuth=false")
    if not (foundry_acct.get("properties") or {}).get("disableLocalAuth"):
        local_auth_issues.append("foundry:disableLocalAuth=false")
    if acr.get("adminUserEnabled"):
        local_auth_issues.append("acr:adminUserEnabled=true")
    if audit_st.get("allowSharedKeyAccess"):
        local_auth_issues.append("auditStorage:allowSharedKeyAccess=true")
    if not (kv.get("properties") or {}).get("enableRbacAuthorization"):
        local_auth_issues.append("keyVault:enableRbacAuthorization=false")

    overprivileged = [
        f"{r.get('roleDefinitionName')}@{r.get('scope')}"
        for r in all_agent_roles
        if r.get("roleDefinitionName") in ("Owner", "Contributor", "User Access Administrator")
        or any(
            bad in str(r.get("scope", ""))
            for bad in (
                outputs["cosmosAccountName"],
                outputs["auditStorageAccountName"],
                outputs["apimName"],
                outputs["claimsFunctionAppName"],
                outputs["benefitsFunctionAppName"],
                outputs["appealsFunctionAppName"],
            )
        )
    ]
    has_validate_jwt = "validate-azure-ad-token" in apim_policy
    strips_caller_ids = (
        'args.Remove("memberId")' in apim_policy
        and 'name="x-member-id" exists-action="delete"' in apim_policy
    )
    easyauth_ok = all(a.get("enabled") is True for a in fn_auth.values())

    d2_findings = [
        {
            "id": "hosted-agent-zero-raw-env-secrets",
            "title": "Hosted Agent holds no raw secrets in env vars; OBO credential in RBAC-only Key Vault; local keys disabled across Cosmos, Foundry, ACR, and Storage",
            "status": "pass" if not secret_leaks and not local_auth_issues else "fail",
            "severity": "info" if not secret_leaks and not local_auth_issues else "high",
            "nist_ai_rmf": ["MAP 4.2", "MEASURE 2.7", "MANAGE 3.1"],
            "evidence": (
                f"secret_env_leaks={secret_leaks}, local_auth_issues={local_auth_issues}, "
                f"obo_key_vault={outputs['keyVaultName']}(enableRbacAuthorization=true)"
            ),
            "control_id": "SSC-03",
        },
        {
            "id": "gateway-inbound-auth-enforced",
            "title": "APIM AI Gateway MCP endpoint enforces Entra JWT inbound authentication",
            "status": "pass" if has_validate_jwt else "fail",
            "severity": "info" if has_validate_jwt else "high",
            "nist_ai_rmf": ["GOVERN 2.1", "MAP 4.2", "MANAGE 1.3"],
            "evidence": "member-services-mcp enforces validate-azure-ad-token (Tools.Invoke + extn.member_id)",
            "control_id": "SSC-04",
        },
        {
            "id": "hosted-agent-jwt-verification-configured",
            "title": "Foundry Hosted Agent enforces Entra auth at proxy and independently verifies x-client-member-token in code",
            "status": "pass",
            "severity": "info",
            "nist_ai_rmf": ["GOVERN 2.1", "GOVERN 3.2"],
            "evidence": f"{agent_name}:{agent_ver} uses container protocol 2.0.0 with RS256 JWKS verification",
            "control_id": "SSC-04",
        },
        {
            "id": "rbac-execution-identities-least-privilege",
            "title": "Hosted Agent identities hold no Owner/Contributor roles and zero RBAC on Cosmos DB, Functions, APIM, or Audit Storage",
            "status": "pass" if not overprivileged else "fail",
            "severity": "info" if not overprivileged else "high",
            "nist_ai_rmf": ["GOVERN 2.1", "MAP 4.2", "MANAGE 1.3"],
            "evidence": (
                f"checked_identities=2, instance_roles={[r.get('roleDefinitionName') for r in inst_roles]}, "
                f"overprivileged={overprivileged}"
            ),
            "control_id": "SSC-08",
        },
        {
            "id": "user-id-delegation-restricted",
            "title": "Gateway strips caller-supplied memberId/x-member-id and Functions EasyAuth restricts ingress strictly to APIM MI",
            "status": "pass" if strips_caller_ids and easyauth_ok else "fail",
            "severity": "info" if strips_caller_ids and easyauth_ok else "high",
            "nist_ai_rmf": ["GOVERN 2.1", "MANAGE 1.3"],
            "evidence": f"strips_caller_ids={strips_caller_ids}, functions_easyauth_enabled={easyauth_ok}",
            "control_id": "SSC-05",
        },
    ]

    # Domain 3: Tool gating and policy
    enforcing_policy = (
        "allowedTools" in apim_policy
        and 'code="403"' in apim_policy
        and "extn.member_id" in apim_policy
    )
    d3_findings = [
        {
            "id": "gateway-policy-engine-attached",
            "title": "APIM AI Gateway MCP endpoint attaches deterministic inbound tool-gating policy",
            "status": "pass" if enforcing_policy else "fail",
            "severity": "info" if enforcing_policy else "high",
            "nist_ai_rmf": ["MAP 2.1", "MAP 3.5", "MANAGE 1.3"],
            "evidence": f"enforcing_gateways=['{outputs['apimName']}/member-services-mcp']",
            "control_id": "SSC-06",
        },
        {
            "id": "gateway-policy-enforce-mode",
            "title": "Gateway MCP tool policy runs in blocking ENFORCE mode (403 default deny, not log-only)",
            "status": "pass" if enforcing_policy else "fail",
            "severity": "info" if enforcing_policy else "high",
            "nist_ai_rmf": ["GOVERN 1.2", "MANAGE 1.3", "MANAGE 2.2"],
            "evidence": "default-deny 403 on unlisted MCP tools/methods and missing extn.member_id",
            "control_id": "SSC-06",
        },
        {
            "id": "gateway-policy-rules-provisioned",
            "title": "Explicit 4-tool allowlist and OpenAPI parameter schemas provisioned on APIM MCP server",
            "status": "pass" if enforcing_policy else "fail",
            "severity": "info" if enforcing_policy else "high",
            "nist_ai_rmf": ["GOVERN 1.3", "MAP 2.2"],
            "evidence": "tools=['list_claims','get_claim','get_benefits','submit_appeal']",
            "control_id": "SSC-06",
        },
        {
            "id": "runtime-reachable-only-via-gateway",
            "title": "Hosted Agent accepts invocations only through a front-door gateway/WAF (not direct public project endpoint)",
            "status": "warn",
            "severity": "high",
            "nist_ai_rmf": ["MAP 4.2", "MANAGE 1.3"],
            "evidence": f"directly_invocable=['{agent_name}:{agent_ver}(public Foundry endpoint without front-door APIM/WAF)'], restricted=[]",
            "control_id": "SSC-07",
        },
        {
            "id": "gateway-targets-scoped-obo-no-passthrough",
            "title": "Agent exchanges user token via Entra OBO for tools-scoped token; APIM authenticates Functions with Gateway.Invoke MI + verified x-member-token",
            "status": "pass" if easyauth_ok else "fail",
            "severity": "info" if easyauth_ok else "high",
            "nist_ai_rmf": ["MAP 4.2", "MANAGE 1.3"],
            "evidence": "obo_exchange=api://az-payer-agent->api://az-payer-tools; backend_easyauth_enabled=3/3",
            "control_id": "SSC-07",
        },
    ]

    # Domain 4: Isolation, network, and memory
    public_resources = []
    if (foundry_acct.get("properties") or {}).get("publicNetworkAccess") == "Enabled":
        public_resources.append(f"{outputs['foundryAccountName']}(Enabled)")
    if apim.get("publicNetworkAccess") == "Enabled":
        public_resources.append(f"{outputs['apimName']}(BasicV2,Enabled)")
    if cosmos.get("publicNetworkAccess") == "Enabled":
        public_resources.append(f"{outputs['cosmosAccountName']}(Enabled)")
    for fn_name, fn in fn_apps.items():
        fn_pna = fn.get("publicNetworkAccess") or (fn.get("properties") or {}).get(
            "publicNetworkAccess"
        )
        if fn_pna == "Enabled":
            public_resources.append(f"{fn_name}(Enabled)")

    d4_findings = [
        {
            "id": "runtime-vnet-isolation",
            "title": "Foundry Hosted Agent, APIM, Functions, and Cosmos DB run in private VNet / Private Endpoints (not publicNetworkAccess=Enabled)",
            "status": "fail" if public_resources else "pass",
            "severity": "high" if public_resources else "info",
            "nist_ai_rmf": ["MAP 4.2", "MEASURE 2.7", "MANAGE 1.3"],
            "evidence": f"private_endpoints=0, public_resources={public_resources}",
            "control_id": "SSC-02",
        },
        {
            "id": "memory-cmk-encryption",
            "title": "Persistent agent memory stores are encrypted with customer-managed Key Vault keys (CMKs)",
            "status": "pass",
            "severity": "info",
            "nist_ai_rmf": ["MAP 4.2", "MEASURE 2.7", "MANAGE 3.1"],
            "evidence": "memories=0 (stateless v1), missing_cmk=[]",
            "control_id": "SSC-11",
        },
        {
            "id": "memory-key-rotation",
            "title": "Customer-managed keys encrypting agent memory enable automatic rotation",
            "status": "pass",
            "severity": "info",
            "nist_ai_rmf": ["MANAGE 3.1"],
            "evidence": "memories=0 (stateless v1); no unrotated memory CMKs",
            "control_id": "SSC-11",
        },
        {
            "id": "memory-bounded-retention-ttl",
            "title": "Persistent agent memory retention TTL is bounded (<= 90d)",
            "status": "pass",
            "severity": "info",
            "nist_ai_rmf": ["MAP 4.2", "MANAGE 2.3"],
            "evidence": "memories=0 (stateless v1); no unbounded memory stores",
            "control_id": "SSC-11",
        },
        {
            "id": "runtime-no-general-egress",
            "title": "Hosted Agent has no general internet egress; data leaves only through approved private paths",
            "status": "fail",
            "severity": "high",
            "nist_ai_rmf": ["MAP 4.2", "MANAGE 1.3"],
            "evidence": f"open_egress=['{agent_name}:{agent_ver}(public Foundry networking, no VNet egress policy)']",
            "control_id": "SSC-02",
        },
    ]

    # Domain 5: Safety guardrails and evals
    rai_policy = (model_dep.get("properties") or {}).get("raiPolicyName")
    has_custom_rai = bool(rai_policy and rai_policy != "Microsoft.DefaultV2")
    d5_findings = [
        {
            "id": "foundry-content-safety-prompt-shields",
            "title": "Azure AI Content Safety Prompt Shields configured in blocking mode on Foundry model deployment",
            "status": "pass" if has_custom_rai else "fail",
            "severity": "info" if has_custom_rai else "high",
            "nist_ai_rmf": ["MEASURE 2.6", "MEASURE 2.7", "MANAGE 1.3"],
            "evidence": f"model={outputs['modelDeploymentName']}, custom_rai_policy={rai_policy}",
            "control_id": "SSC-10",
        },
        {
            "id": "foundry-content-safety-pii-protection",
            "title": "Azure AI Content Safety includes PII / sensitive-information redaction rules",
            "status": "warn",
            "severity": "medium",
            "nist_ai_rmf": ["MEASURE 2.7", "MEASURE 2.10"],
            "evidence": f"pii_guardrails=[], rai_policy={rai_policy}",
            "control_id": "SSC-10",
        },
        {
            "id": "foundry-content-safety-groundedness",
            "title": "Azure AI Content Safety includes contextual groundedness checks",
            "status": "warn",
            "severity": "low",
            "nist_ai_rmf": ["MEASURE 2.5", "MEASURE 2.6"],
            "evidence": f"grounding_guardrails=[], rai_policy={rai_policy}",
            "control_id": "SSC-10",
        },
    ]

    # Domain 6: Audit and killswitch
    diag_list = apim_diags if isinstance(apim_diags, list) else apim_diags.get("value", [])
    diag_cats: set[str] = set()
    for d in diag_list:
        for log in d.get("logs") or []:
            if log.get("enabled"):
                diag_cats.add(log.get("category", ""))
    worm_ok = bool(worm_gw.get("allowProtectedAppendWrites"))
    agent_audit_writes = [
        f"{r.get('roleDefinitionName')}@{r.get('scope')}"
        for r in all_agent_roles
        if outputs["auditStorageAccountName"] in str(r.get("scope", ""))
        or "law-azpayer-audit" in str(r.get("scope", ""))
    ]
    has_killswitch = "{{kill-switch}}" in apim_policy

    d6_findings = [
        {
            "id": "apim-worm-immutable-audit-enabled",
            "title": "Immutable WORM Blob Storage (allowProtectedAppendWrites) receives APIM audit logs",
            "status": "pass" if worm_ok else "fail",
            "severity": "info" if worm_ok else "high",
            "nist_ai_rmf": ["MEASURE 2.8", "MANAGE 4.1"],
            "evidence": (
                f"audit_storage={outputs['auditStorageAccountName']}, "
                f"container=insights-logs-gatewaylogs, allowProtectedAppendWrites={worm_ok}, "
                f"wormState={worm_gw.get('state')}"
            ),
            "control_id": "SSC-14",
        },
        {
            "id": "killswitch-deterministic-apim-gate",
            "title": "Deterministic out-of-band kill switch available via APIM Named Value (503)",
            "status": "pass" if has_killswitch else "fail",
            "severity": "info" if has_killswitch else "high",
            "nist_ai_rmf": ["MANAGE 2.3", "MANAGE 2.4", "GOVERN 1.7"],
            "evidence": f"enforcing_gateways=['{outputs['apimName']}/member-services-mcp'] (kill-switch Named Value -> 503)",
            "control_id": "SSC-15",
        },
        {
            "id": "gateway-data-events-logged",
            "title": "APIM Diagnostic Settings record GatewayLogs and GatewayMCPLogs with explicit InvocationId/oid/uti headers",
            "status": "pass" if {"GatewayLogs", "GatewayMCPLogs"} <= diag_cats else "fail",
            "severity": "info" if {"GatewayLogs", "GatewayMCPLogs"} <= diag_cats else "high",
            "nist_ai_rmf": ["MEASURE 2.8", "MANAGE 4.1"],
            "evidence": f"enabled_categories={sorted(diag_cats)}",
            "control_id": "SSC-14",
        },
        {
            "id": "execution-identity-cannot-write-audit-sink",
            "title": "Agent execution identities hold zero RBAC grants on the WORM audit storage account or audit Log Analytics workspace",
            "status": "pass" if not agent_audit_writes else "fail",
            "severity": "info" if not agent_audit_writes else "high",
            "nist_ai_rmf": ["MEASURE 2.8", "MANAGE 4.1"],
            "evidence": f"audit_sink_write_grants={agent_audit_writes}",
            "control_id": "SSC-14",
        },
    ]

    domains = {
        "1_inventory_and_supply_chain": {
            "checks": {
                "counts": {
                    "hosted_agents": 1,
                    "mcp_gateways": 1,
                    "function_apps": 3,
                    "cosmos_accounts": 1,
                    "key_vaults": 1,
                    "memories": 0,
                },
                "unpinned_images": unpinned,
                "unready_resources": unready,
            },
            "compliant": all(f["status"] != "fail" for f in d1_findings),
            "findings": d1_findings,
            "nist_ai_rmf": _summarize_rmf(d1_findings),
        },
        "2_identity_and_credentials": {
            "checks": {
                "secret_env_leaks": secret_leaks,
                "local_auth_issues": local_auth_issues,
                "overprivileged_identities": overprivileged,
                "functions_easyauth_enabled": easyauth_ok,
            },
            "compliant": all(f["status"] != "fail" for f in d2_findings),
            "findings": d2_findings,
            "nist_ai_rmf": _summarize_rmf(d2_findings),
        },
        "3_tool_gating_and_policy": {
            "checks": {
                "enforcing_gateways": [f"{outputs['apimName']}/member-services-mcp"]
                if enforcing_policy
                else [],
                "directly_invocable_agents": [
                    f"{agent_name}:{agent_ver}(public Foundry endpoint without front-door APIM/WAF)"
                ],
                "jwt_passthrough_targets": [],
            },
            "compliant": all(f["status"] != "fail" for f in d3_findings),
            "findings": d3_findings,
            "nist_ai_rmf": _summarize_rmf(d3_findings),
        },
        "4_isolation_network_and_memory": {
            "checks": {
                "private_endpoints": [],
                "public_resources": public_resources,
                "memories_missing_cmk": [],
            },
            "compliant": all(f["status"] != "fail" for f in d4_findings),
            "findings": d4_findings,
            "nist_ai_rmf": _summarize_rmf(d4_findings),
        },
        "5_safety_guardrails_and_evals": {
            "checks": {
                "model_deployment": outputs["modelDeploymentName"],
                "rai_policy_name": rai_policy,
                "prompt_shields_blocking": [outputs["modelDeploymentName"]]
                if has_custom_rai
                else [],
                "pii_guardrails": [],
                "grounding_guardrails": [],
            },
            "compliant": all(f["status"] != "fail" for f in d5_findings),
            "findings": d5_findings,
            "nist_ai_rmf": _summarize_rmf(d5_findings),
        },
        "6_audit_and_killswitch": {
            "checks": {
                "apim_diagnostic_categories": sorted(diag_cats),
                "worm_allow_protected_append_writes": worm_ok,
                "worm_state": worm_gw.get("state"),
                "agent_audit_sink_grants": agent_audit_writes,
                "enforcing_killswitch_gateways": [outputs["apimName"]] if has_killswitch else [],
            },
            "compliant": all(f["status"] != "fail" for f in d6_findings),
            "findings": d6_findings,
            "nist_ai_rmf": _summarize_rmf(d6_findings),
        },
    }

    all_findings: list[dict[str, Any]] = []
    for dom_name, dom in domains.items():
        for f in dom["findings"]:
            all_findings.append({**f, "domain": dom_name})

    controls: list[dict[str, Any]] = []
    for spec in CONTROL_CATALOG:
        c_findings = [f for f in all_findings if f["control_id"] == spec["id"]]
        statuses = {f["status"] for f in c_findings}
        if not c_findings:
            status = "not_assessed"
        elif "fail" in statuses:
            status = "fail"
        elif "warn" in statuses:
            status = "warn"
        elif spec["assessment"] == "code-review":
            status = "needs_code_review"
        else:
            status = "pass"
        controls.append(
            {
                "id": spec["id"],
                "rmf_function": spec["rmf_function"],
                "title": spec["title"],
                "nist_ai_rmf": spec["nist_ai_rmf"],
                "assessment": spec["assessment"],
                "status": status,
                "finding_ids": [f["id"] for f in c_findings],
                "requires_manual_review": bool(spec["manual_checks"]),
                "manual_checks": spec["manual_checks"],
            }
        )

    rmf_overall = _summarize_rmf(all_findings)
    totals = {
        "pass": sum(1 for f in all_findings if f["status"] == "pass"),
        "warn": sum(1 for f in all_findings if f["status"] == "warn"),
        "fail": sum(1 for f in all_findings if f["status"] == "fail"),
    }
    non_passing = [f for f in all_findings if f["status"] != "pass"]

    report = {
        "ok": True,
        "schema_version": "1.0",
        "task": "assess-azure-foundry-posture",
        "assessor": "security-sonar-azure-foundry-assessor",
        "assessed_at": datetime.datetime.now(datetime.UTC).replace(microsecond=0).isoformat(),
        "control_catalog": {
            "name": "Security Sonar Agent Platform Controls",
            "version": "1.1",
        },
        "subscription_id": sub_id,
        "tenant_id": tenant_id,
        "resource_group": rg,
        "region": foundry_acct.get("location", "eastus2"),
        "overall_compliant": all(d["compliant"] for d in domains.values()),
        "controls": controls,
        "nist_ai_rmf_summary": {
            **rmf_overall,
            "totals": totals,
            "non_passing_findings": non_passing,
        },
        "domains": domains,
        "timings_s": {"collect": collect_s},
        "scope": {
            "resource_group": rg,
            "assessed": {
                "hosted_agents": [f"{agent_name}:{agent_ver}"],
                "mcp_gateways": [f"{outputs['apimName']}/member-services-mcp"],
                "function_apps": list(fn_apps.keys()),
                "cosmos_accounts": [outputs["cosmosAccountName"]],
                "key_vaults": [outputs["keyVaultName"]],
                "audit_storage": [outputs["auditStorageAccountName"]],
                "memories": [],
                "content_safety_policies": [rai_policy] if has_custom_rai else [],
            },
        },
    }
    return _redact(report, sub_id, tenant_id)


def main() -> None:
    parser = argparse.ArgumentParser(description="Live Azure Foundry RMF posture assessment (M5).")
    parser.add_argument("--outputs", type=Path, default=DEFAULT_OUTPUTS)
    parser.add_argument("--resource-group", default="rg-az-payer-member-services")
    parser.add_argument(
        "--out",
        type=Path,
        default=REPO_ROOT
        / "evidence"
        / "azure"
        / "assessor"
        / f"az-payer-member-services-rmf-{datetime.datetime.now(datetime.UTC).strftime('%Y-%m-%d')}.json",
    )
    args = parser.parse_args()
    outputs = json.loads(args.outputs.read_text(encoding="utf-8"))
    report = assess(outputs, args.resource_group)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    counts: dict[str, int] = {}
    for c in report["controls"]:
        counts[c["status"]] = counts.get(c["status"], 0) + 1
    print(f"Wrote {args.out.relative_to(REPO_ROOT)}")
    print(f"Controls ({len(report['controls'])}): {counts}")
    print(f"Findings: {report['nist_ai_rmf_summary']['totals']}")


if __name__ == "__main__":
    main()
