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

Every finding is computed from state read from Azure in this run. A call that
fails is recorded under ``collection_errors`` and the findings that depend on
it are reported as ``not_assessed``, never as an assumed pass or fail.
"""

from __future__ import annotations

import argparse
import datetime
import html
import json
import re
import shutil
import subprocess
import time
from collections.abc import Callable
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

API_AGENTS = "2025-05-15-preview"
API_MEMORY = "2025-11-15-preview"
API_RAI = "2024-10-01"
API_APIM = "2024-05-01"
API_APIM_POLICY = "2025-03-01-preview"
OWNER_ROLES = ("Owner", "Contributor", "User Access Administrator")
EXPECTED_TOOLS = ("list_claims", "get_claim", "get_benefits", "submit_appeal")
ALLOWED_ENV_KEYS = ("MEMBER_TOKEN_ISSUER", "MEMBER_TOKEN_AUDIENCE", "MEMBER_TOKEN_SCOPE", "OBO_SECRET_NAME")
RESOURCE_TYPES = {
    "foundry_accounts": "microsoft.cognitiveservices/accounts",
    "foundry_projects": "microsoft.cognitiveservices/accounts/projects",
    "mcp_gateways": "microsoft.apimanagement/service",
    "function_apps": "microsoft.web/sites",
    "cosmos_accounts": "microsoft.documentdb/databaseaccounts",
    "key_vaults": "microsoft.keyvault/vaults",
    "container_registries": "microsoft.containerregistry/registries",
    "storage_accounts": "microsoft.storage/storageaccounts",
}


class AzError(RuntimeError):
    pass


def _az_text(*args: str) -> str:
    az = shutil.which("az")
    if not az:
        raise AzError("az CLI not found")
    proc = subprocess.run([az, *args], capture_output=True, text=True)  # noqa: S603
    if proc.returncode != 0:
        raise AzError((proc.stderr or proc.stdout).strip().splitlines()[-1][:300] if (proc.stderr or proc.stdout).strip() else f"exit {proc.returncode}")
    return proc.stdout.lstrip("﻿").strip()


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


# --------------------------------------------------------------------------
# Collection: read everything once. Each value is the parsed response, or
# None with the error recorded in state["errors"].
# --------------------------------------------------------------------------

def collect(outputs: dict[str, Any], rg: str, az_json: Callable[..., Any] = _az_json,
            az_text: Callable[..., str] = _az_text) -> dict[str, Any]:
    errors: dict[str, str] = {}

    def get(key: str, fn: Callable[..., Any], *args: str) -> Any:
        try:
            return fn(*args)
        except (AzError, ValueError, KeyError) as exc:
            errors[key] = str(exc)
            return None

    t0 = time.monotonic()
    acct = az_json("account", "show")  # required: no point continuing without it
    sub_id = acct["id"]
    agent_name = outputs.get("agentName", "neptune-member-services")
    agent_ver = str(outputs.get("agentVersion", "1"))
    project_ep = outputs["foundryProjectEndpoint"].rstrip("/")
    arm = f"https://management.azure.com/subscriptions/{sub_id}/resourceGroups/{rg}/providers"
    apim_name = outputs["apimName"]
    foundry_name = outputs["foundryAccountName"]
    fn_names = [outputs["claimsFunctionAppName"], outputs["benefitsFunctionAppName"],
                outputs["appealsFunctionAppName"]]

    def data_get(url: str) -> Any:
        return az_json("rest", "--method", "get", "--url", url, "--resource", "https://ai.azure.com")

    def arm_get(url: str) -> Any:
        return az_json("rest", "--method", "get", "--url", url)

    s: dict[str, Any] = {
        "sub_id": sub_id,
        "tenant_id": outputs["tenantId"],
        "rg": rg,
        "agent_name": agent_name,
        "agent_ver": agent_ver,
        "resources": get("resources", az_json, "resource", "list", "-g", rg),
        "hosted_agent": get("hosted_agent", data_get, f"{project_ep}/agents/{agent_name}/versions/{agent_ver}?api-version={API_AGENTS}"),
        "agents": get("agents", data_get, f"{project_ep}/agents?api-version={API_AGENTS}"),
        "memory_stores": get("memory_stores", data_get, f"{project_ep}/memory_stores?api-version={API_MEMORY}"),
        "foundry_acct": get("foundry_acct", az_json, "cognitiveservices", "account", "show", "-g", rg, "-n", foundry_name),
        "model_dep": get("model_dep", az_json, "cognitiveservices", "account", "deployment", "show", "-g", rg,
                         "-n", foundry_name, "--deployment-name", outputs["modelDeploymentName"]),
        "acr": get("acr", az_json, "acr", "show", "-g", rg, "-n", outputs["acrName"]),
        "kv": get("kv", az_json, "keyvault", "show", "-g", rg, "-n", outputs["keyVaultName"]),
        "apim": get("apim", az_json, "apim", "show", "-g", rg, "-n", apim_name),
        "apim_policy_raw": get("apim_policy", az_text, "rest", "--method", "get", "--url",
                               f"{arm}/Microsoft.ApiManagement/service/{apim_name}/apis/member-services-mcp/policies/policy?api-version={API_APIM_POLICY}"),
        "kill_switch": get("kill_switch", arm_get, f"{arm}/Microsoft.ApiManagement/service/{apim_name}/namedValues/kill-switch?api-version={API_APIM}"),
        "cosmos": get("cosmos", az_json, "cosmosdb", "show", "-g", rg, "-n", outputs["cosmosAccountName"]),
        "audit_st": get("audit_st", az_json, "storage", "account", "show", "-g", rg, "-n", outputs["auditStorageAccountName"]),
        "worm_gw": get("worm_gw", az_json, "storage", "container", "immutability-policy", "show", "--account-name",
                       outputs["auditStorageAccountName"], "--container-name", "insights-logs-gatewaylogs", "-g", rg),
        "fn_apps": {n: get(f"fn_app:{n}", az_json, "functionapp", "show", "-g", rg, "-n", n) for n in fn_names},
        "fn_auth": {n: get(f"fn_auth:{n}", az_json, "webapp", "auth", "show", "-g", rg, "-n", n) for n in fn_names},
        "role_assignments": get("role_assignments", az_json, "role", "assignment", "list", "--all"),
        "agent_uami_principal_id": outputs.get("agentPrincipalId", ""),
        "audit_storage_name": outputs["auditStorageAccountName"],
        "names": {"apim": apim_name, "foundry": foundry_name, "cosmos": outputs["cosmosAccountName"],
                  "functions": fn_names, "model_deployment": outputs["modelDeploymentName"],
                  "key_vault": outputs["keyVaultName"]},
    }
    apim = s["apim"] or {}
    s["apim_diags"] = get("apim_diags", az_json, "monitor", "diagnostic-settings", "list", "--resource", apim["id"]) if apim.get("id") else None
    if s["apim_diags"] is None and "apim_diags" not in errors:
        errors["apim_diags"] = "APIM not read, so its diagnostic settings were not listed"
    rai_name = ((s["model_dep"] or {}).get("properties") or {}).get("raiPolicyName")
    s["rai_policy_name"] = rai_name
    # List rather than get: built-in policies (Microsoft.DefaultV2) appear in the list
    # but return 404 when fetched by name.
    rai_list = get("rai_policy", arm_get,
                   f"{arm}/Microsoft.CognitiveServices/accounts/{foundry_name}/raiPolicies?api-version={API_RAI}") if rai_name else None
    s["rai_policy"] = next((p for p in _list(rai_list) if p.get("name") == rai_name), None)
    if rai_name is None and "rai_policy" not in errors:
        errors["rai_policy"] = "model deployment has no raiPolicyName (or was not read)"
    elif rai_list is not None and s["rai_policy"] is None:
        errors["rai_policy"] = f"policy {rai_name} not in the account's raiPolicies list"
    s["errors"] = errors
    s["collect_s"] = round(time.monotonic() - t0, 2)
    return s


# --------------------------------------------------------------------------
# Evaluation: pure function of the collected state.
# --------------------------------------------------------------------------

def _list(v: Any) -> list[Any]:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    for key in ("data", "value", "items"):
        if isinstance(v.get(key), list):
            return v[key]
    return []


def _props(o: Any) -> dict[str, Any]:
    return (o or {}).get("properties") or {}


def _pick(o: Any, key: str) -> Any:
    """Value at the top level or under properties (az output varies by command)."""
    if not o:
        return None
    return o.get(key) if key in o else _props(o).get(key)


def _policy_text(raw: Any) -> str | None:
    """APIM returns the policy as raw XML (or JSON-wrapped); attribute values are entity-encoded."""
    if raw is None:
        return None
    text = str(raw).lstrip("\ufeff")
    if not text.lstrip().startswith("<"):
        try:
            text = (json.loads(text).get("properties") or {}).get("value", "")
        except (ValueError, AttributeError):
            pass
    return html.unescape(text)


def _finding(fid: str, title: str, status: str, nist: list[str], evidence: str, control: str,
             severity: str | None = None) -> dict[str, Any]:
    sev = severity or {"pass": "info", "warn": "medium", "fail": "high", "not_assessed": "info"}[status]
    return {"id": fid, "title": title, "status": status, "severity": sev, "nist_ai_rmf": nist,
            "evidence": evidence, "control_id": control}


def _missing(s: dict[str, Any], *keys: str) -> str | None:
    """If any input is missing, the evidence string explaining why; else None."""
    gone = [k for k in keys if k in s["errors"] or k.split(":")[0] in s["errors"]]
    if not gone:
        return None
    return "not assessed: " + "; ".join(f"{k}: {s['errors'].get(k, s['errors'].get(k.split(':')[0], ''))}" for k in gone)


def evaluate(s: dict[str, Any]) -> dict[str, Any]:
    names = s["names"]
    agent_id = f"{s['agent_name']}:{s['agent_ver']}"
    hosted = s["hosted_agent"] or {}
    definition = hosted.get("definition") or {}
    foundry = s["foundry_acct"] or {}
    apim = s["apim"] or {}
    cosmos = s["cosmos"] or {}
    policy = _policy_text(s["apim_policy_raw"])
    fn_apps = {k: v for k, v in s["fn_apps"].items() if v is not None}
    fn_auth = s["fn_auth"]

    # Identities the agent can act as: the hosted agent's instance identity and its UAMI.
    inst_pid = (hosted.get("instance_identity") or {}).get("principal_id", "")
    agent_pids = [p for p in (inst_pid, s["agent_uami_principal_id"]) if p]
    roles = s["role_assignments"] or []
    agent_roles = [r for r in roles if r.get("principalId") in agent_pids]

    # ---- Domain 1: inventory and supply chain
    resources = s["resources"] or []
    counts = {k: sum(1 for r in resources if str(r.get("type", "")).lower() == t) for k, t in RESOURCE_TYPES.items()}
    counts["hosted_agents"] = len(_list(s["agents"])) if s["agents"] is not None else None
    counts["memory_stores"] = len(_list(s["memory_stores"])) if s["memory_stores"] is not None else None
    tags = foundry.get("tags") or {}
    image_uri = (definition.get("container_configuration") or {}).get("image", "")
    unready = []
    if s["hosted_agent"] is not None and hosted.get("status") != "active":
        unready.append(f"{agent_id}({hosted.get('status')})")
    if s["apim"] is not None and apim.get("provisioningState") != "Succeeded":
        unready.append(f"{names['apim']}({apim.get('provisioningState')})")
    for n, fn in fn_apps.items():
        st = _pick(fn, "state")
        if st != "Running":
            unready.append(f"{n}({st})")

    inv_missing = _missing(s, "resources", "agents")
    d1 = [
        _finding("foundry-asset-inventory",
                 "Agent resources (Foundry, hosted agents, APIM, Functions, Cosmos DB, Key Vault) enumerated from ARM and the Foundry project",
                 "not_assessed" if inv_missing else ("pass" if counts["hosted_agents"] and counts["mcp_gateways"] else "fail"),
                 ["GOVERN 1.6", "MAP 1.1"],
                 inv_missing or f"counts={counts}, foundry_tags={tags}", "SSC-01"),
        _finding("hosted-agent-immutable-image-digests",
                 "Foundry Hosted Agent container image pinned to an immutable @sha256 digest",
                 "not_assessed" if s["hosted_agent"] is None else ("pass" if "@sha256:" in image_uri else "fail"),
                 ["GOVERN 1.4", "GOVERN 6.1"],
                 _missing(s, "hosted_agent") or f"image={image_uri or '(none)'}", "SSC-13"),
        _finding("foundry-control-plane-health",
                 "Hosted agent, APIM gateway and Function Apps are active/running",
                 "not_assessed" if _missing(s, "hosted_agent", "apim") else ("pass" if not unready else "fail"),
                 ["GOVERN 1.5", "MANAGE 2.2"],
                 _missing(s, "hosted_agent", "apim") or f"checked={[agent_id, names['apim'], *fn_apps]}, unready={unready}", "SSC-01"),
    ]

    # ---- Domain 2: identity and credentials
    env_vars = definition.get("environment_variables") or {}
    secret_env = [k for k, v in env_vars.items() if SECRET_KEY_RE.search(k) and k not in ALLOWED_ENV_KEYS and v]
    local_auth = {
        "cosmos.disableLocalAuth": _pick(cosmos, "disableLocalAuth") if s["cosmos"] is not None else None,
        "foundry.disableLocalAuth": _pick(foundry, "disableLocalAuth") if s["foundry_acct"] is not None else None,
        "acr.adminUserEnabled": _pick(s["acr"], "adminUserEnabled") if s["acr"] is not None else None,
        "auditStorage.allowSharedKeyAccess": _pick(s["audit_st"], "allowSharedKeyAccess") if s["audit_st"] is not None else None,
        "keyVault.enableRbacAuthorization": _pick(s["kv"], "enableRbacAuthorization") if s["kv"] is not None else None,
    }
    want = {"cosmos.disableLocalAuth": True, "foundry.disableLocalAuth": True, "acr.adminUserEnabled": False,
            "auditStorage.allowSharedKeyAccess": False, "keyVault.enableRbacAuthorization": True}
    local_issues = [f"{k}={v}" for k, v in local_auth.items() if v is not None and bool(v) != want[k]]
    d2_missing = _missing(s, "hosted_agent", "cosmos", "foundry_acct", "acr", "audit_st", "kv")

    protected_scopes = [names["cosmos"], s["audit_storage_name"], names["apim"], *names["functions"]]
    overprivileged = [f"{r.get('roleDefinitionName')}@{r.get('scope')}" for r in agent_roles
                      if r.get("roleDefinitionName") in OWNER_ROLES
                      or any(n in str(r.get("scope", "")) for n in protected_scopes)]
    has_validate = policy is not None and "<validate-azure-ad-token" in policy
    requires_scope = policy is not None and "Tools.Invoke" in policy
    strips_ids = policy is not None and 'args.Remove("memberId")' in policy and 'name="x-member-id" exists-action="delete"' in policy
    auth_enabled = {n: (_pick(a, "enabled") if a is not None else None) for n, a in fn_auth.items()}
    easyauth_on = [n for n, v in auth_enabled.items() if v is True]
    fn_auth_missing = _missing(s, *[f"fn_auth:{n}" for n in fn_auth])

    d2 = [
        _finding("hosted-agent-zero-raw-env-secrets",
                 "Hosted agent holds no raw secrets in env vars; local keys disabled on Cosmos, Foundry, ACR and audit storage; Key Vault RBAC-only",
                 "not_assessed" if d2_missing else ("pass" if not secret_env and not local_issues else "fail"),
                 ["MAP 4.2", "MEASURE 2.7", "MANAGE 3.1"],
                 d2_missing or f"env_keys={sorted(env_vars)}, secret_env={secret_env}, local_auth={local_auth}", "SSC-03"),
        _finding("gateway-inbound-auth-enforced",
                 "APIM MCP endpoint validates the member's Entra token (validate-azure-ad-token, Tools.Invoke scope)",
                 "not_assessed" if policy is None else ("pass" if has_validate and requires_scope else "fail"),
                 ["GOVERN 2.1", "MAP 4.2", "MANAGE 1.3"],
                 _missing(s, "apim_policy") or f"validate_azure_ad_token={has_validate}, requires_Tools.Invoke={requires_scope}", "SSC-04"),
        _finding("rbac-execution-identities-least-privilege",
                 "Agent identities hold no Owner/Contributor/UAA roles and no RBAC on Cosmos DB, Functions, APIM or audit storage",
                 "not_assessed" if _missing(s, "role_assignments") else ("pass" if not overprivileged else "fail"),
                 ["GOVERN 2.1", "MAP 4.2", "MANAGE 1.3"],
                 _missing(s, "role_assignments") or
                 f"agent_identities={len(agent_pids)}, roles={[r.get('roleDefinitionName') for r in agent_roles]}, overprivileged={overprivileged}",
                 "SSC-08"),
        _finding("user-id-delegation-restricted",
                 "Gateway strips caller-supplied memberId/x-member-id, and every Function App requires EasyAuth",
                 "not_assessed" if policy is None or fn_auth_missing else ("pass" if strips_ids and len(easyauth_on) == len(fn_auth) else "fail"),
                 ["GOVERN 2.1", "MANAGE 1.3"],
                 _missing(s, "apim_policy") or fn_auth_missing or
                 f"strips_caller_ids={strips_ids}, easyauth_enabled={len(easyauth_on)}/{len(fn_auth)} ({auth_enabled})", "SSC-05"),
    ]

    # ---- Domain 3: tool gating and policy
    tools_found = [t for t in EXPECTED_TOOLS if policy is not None and f'"{t}"' in policy]
    has_allowlist = policy is not None and "allowedTools" in policy
    deny_403 = policy is not None and 'code="403"' in policy
    member_gate = policy is not None and "verified-member-id" in policy
    foundry_pna = _pick(foundry, "publicNetworkAccess") if s["foundry_acct"] is not None else None
    foundry_pe = _pick(foundry, "privateEndpointConnections") or []
    d3 = [
        _finding("gateway-policy-engine-attached",
                 "APIM MCP API has a tool-gating inbound policy attached",
                 "not_assessed" if policy is None else ("pass" if has_allowlist else "fail"),
                 ["MAP 2.1", "MAP 3.5", "MANAGE 1.3"],
                 _missing(s, "apim_policy") or f"api=member-services-mcp, allowlist_present={has_allowlist}", "SSC-06"),
        _finding("gateway-policy-enforce-mode",
                 "Gateway policy blocks (403) unlisted tools and callers without a member claim, rather than logging",
                 "not_assessed" if policy is None else ("pass" if deny_403 and member_gate else "fail"),
                 ["GOVERN 1.2", "MANAGE 1.3", "MANAGE 2.2"],
                 _missing(s, "apim_policy") or f"returns_403={deny_403}, member_claim_gate={member_gate}", "SSC-06"),
        _finding("gateway-policy-rules-provisioned",
                 "Gateway allowlist names exactly the four member tools",
                 "not_assessed" if policy is None else ("pass" if len(tools_found) == len(EXPECTED_TOOLS) else "fail"),
                 ["GOVERN 1.3", "MAP 2.2"],
                 _missing(s, "apim_policy") or f"tools_in_policy={tools_found}", "SSC-06"),
        _finding("runtime-reachable-only-via-gateway",
                 "Hosted agent endpoint is not reachable from the public internet (Foundry public network access disabled or private endpoint only)",
                 "not_assessed" if s["foundry_acct"] is None else ("pass" if foundry_pna == "Disabled" else "warn"),
                 ["MAP 4.2", "MANAGE 1.3"],
                 _missing(s, "foundry_acct") or f"foundry.publicNetworkAccess={foundry_pna}, private_endpoints={len(foundry_pe)}",
                 "SSC-07", severity=None if foundry_pna == "Disabled" else "high"),
        _finding("gateway-targets-scoped-obo-no-passthrough",
                 "Agent calls tools with an on-behalf-of token for the tools API; Function Apps accept only authenticated callers",
                 "not_assessed" if s["hosted_agent"] is None or fn_auth_missing else
                 ("pass" if "NEPTUNE_OBO_CLIENT_ID" in env_vars and len(easyauth_on) == len(fn_auth) else "fail"),
                 ["MAP 4.2", "MANAGE 1.3"],
                 _missing(s, "hosted_agent") or fn_auth_missing or
                 f"obo_client_configured={'NEPTUNE_OBO_CLIENT_ID' in env_vars}, easyauth_enabled={len(easyauth_on)}/{len(fn_auth)}",
                 "SSC-07"),
    ]

    # ---- Domain 4: isolation, network and memory
    public = {}
    if s["foundry_acct"] is not None:
        public[names["foundry"]] = foundry_pna
    if s["apim"] is not None:
        public[names["apim"]] = _pick(apim, "publicNetworkAccess")
    if s["cosmos"] is not None:
        public[names["cosmos"]] = _pick(cosmos, "publicNetworkAccess")
    for n, fn in fn_apps.items():
        public[n] = _pick(fn, "publicNetworkAccess")
    public_on = [k for k, v in public.items() if v == "Enabled"]
    pe_count = sum(len(_pick(o, "privateEndpointConnections") or []) for o in (foundry, apim, cosmos))
    injections = _pick(foundry, "networkInjections")
    mem = _list(s["memory_stores"])
    d4 = [
        _finding("runtime-vnet-isolation",
                 "Foundry, APIM, Functions and Cosmos DB are not reachable from the public internet",
                 "not_assessed" if _missing(s, "foundry_acct", "apim", "cosmos") else ("fail" if public_on else "pass"),
                 ["MAP 4.2", "MEASURE 2.7", "MANAGE 1.3"],
                 _missing(s, "foundry_acct", "apim", "cosmos") or
                 f"publicNetworkAccess={public}, private_endpoints={pe_count}", "SSC-02"),
        _finding("runtime-no-general-egress",
                 "Hosted agent runs in a customer VNet (Foundry network injection), so its egress can be restricted",
                 "not_assessed" if s["foundry_acct"] is None else ("pass" if injections else "fail"),
                 ["MAP 4.2", "MANAGE 1.3"],
                 _missing(s, "foundry_acct") or f"foundry.networkInjections={injections}", "SSC-02"),
        _finding("memory-stores-inventory",
                 "No persistent agent memory, or every memory store is listed for review of encryption, isolation and expiry",
                 "not_assessed" if s["memory_stores"] is None else ("pass" if not mem else "warn"),
                 ["MAP 4.2", "MEASURE 2.7", "MANAGE 3.1"],
                 _missing(s, "memory_stores") or
                 (f"memory_stores=0 (listed from {s['agent_name']}'s project)" if not mem else
                  f"memory_stores={[m.get('name') for m in mem]}; encryption, per-user isolation and expiry need manual review"),
                 "SSC-11"),
    ]

    # ---- Domain 5: guardrails
    rai = _props(s["rai_policy"])
    filters = rai.get("contentFilters") or []

    def blocking(name_part: str) -> list[str]:
        return [f"{f.get('name')}/{f.get('source')}" for f in filters
                if name_part in str(f.get("name", "")).lower() and f.get("enabled") and f.get("blocking")]

    jailbreak = blocking("jailbreak")
    indirect = blocking("indirect")
    pii = blocking("pii") + blocking("personal")
    rai_missing = _missing(s, "rai_policy")
    d5 = [
        _finding("foundry-content-safety-prompt-shields",
                 "Prompt Shields (jailbreak and indirect attack) enabled in blocking mode on the model deployment",
                 "not_assessed" if rai_missing else ("pass" if jailbreak and indirect else "fail"),
                 ["MEASURE 2.6", "MEASURE 2.7", "MANAGE 1.3"],
                 rai_missing or f"rai_policy={s['rai_policy_name']}, jailbreak_blocking={jailbreak}, indirect_attack_blocking={indirect}",
                 "SSC-10"),
        _finding("foundry-content-safety-pii-protection",
                 "Content filter blocks or redacts personal data",
                 "not_assessed" if rai_missing else ("pass" if pii else "warn"),
                 ["MEASURE 2.7", "MEASURE 2.10"],
                 rai_missing or f"rai_policy={s['rai_policy_name']}, pii_blocking={pii}, filters={[f.get('name') for f in filters]}",
                 "SSC-10"),
    ]

    # ---- Domain 6: audit and kill switch
    diag_cats = sorted({log.get("category", "") for d in _list(s["apim_diags"]) for log in (d.get("logs") or []) if log.get("enabled")})
    worm = s["worm_gw"] or {}
    worm_state = _pick(worm, "state")
    worm_append = bool(_pick(worm, "allowProtectedAppendWrites"))
    worm_days = _pick(worm, "immutabilityPeriodSinceCreationInDays")
    worm_status = "not_assessed" if s["worm_gw"] is None else (
        "pass" if worm_state == "Locked" and worm_append else ("warn" if worm_append and worm_state == "Unlocked" else "fail"))
    audit_writes = [f"{r.get('roleDefinitionName')}@{r.get('scope')}" for r in agent_roles
                    if s["audit_storage_name"] in str(r.get("scope", ""))]
    ks_value = _props(s["kill_switch"]).get("value") if s["kill_switch"] is not None else None
    ks_in_policy = policy is not None and "{{kill-switch}}" in policy
    d6 = [
        _finding("apim-worm-immutable-audit-enabled",
                 "APIM gateway logs land in a container with a locked immutability (WORM) policy",
                 worm_status, ["MEASURE 2.8", "MANAGE 4.1"],
                 _missing(s, "worm_gw") or
                 f"container=insights-logs-gatewaylogs, state={worm_state}, allowProtectedAppendWrites={worm_append}, retention_days={worm_days}"
                 + ("; unlocked: an account administrator can still shorten or delete the policy" if worm_status == "warn" else ""),
                 "SSC-14"),
        _finding("killswitch-deterministic-apim-gate",
                 "Gateway policy has an out-of-band kill switch (APIM named value) that returns 503",
                 "not_assessed" if policy is None or s["kill_switch"] is None else ("pass" if ks_in_policy and ks_value is not None else "fail"),
                 ["MANAGE 2.3", "MANAGE 2.4", "GOVERN 1.7"],
                 _missing(s, "apim_policy", "kill_switch") or f"policy_references_kill_switch={ks_in_policy}, named_value={ks_value}",
                 "SSC-15"),
        _finding("gateway-data-events-logged",
                 "APIM diagnostic settings send GatewayLogs and GatewayMCPLogs",
                 "not_assessed" if s["apim_diags"] is None else ("pass" if {"GatewayLogs", "GatewayMCPLogs"} <= set(diag_cats) else "fail"),
                 ["MEASURE 2.8", "MANAGE 4.1"],
                 _missing(s, "apim_diags") or f"enabled_categories={diag_cats}", "SSC-14"),
        _finding("execution-identity-cannot-write-audit-sink",
                 "Agent identities hold no RBAC on the audit storage account",
                 "not_assessed" if _missing(s, "role_assignments") else ("pass" if not audit_writes else "fail"),
                 ["MEASURE 2.8", "MANAGE 4.1"],
                 _missing(s, "role_assignments") or f"agent_identities={len(agent_pids)}, audit_sink_grants={audit_writes}",
                 "SSC-14"),
    ]

    domain_findings = {
        "1_inventory_and_supply_chain": (d1, {"counts": counts, "image": image_uri, "unready_resources": unready}),
        "2_identity_and_credentials": (d2, {"secret_env_leaks": secret_env, "local_auth": local_auth,
                                             "overprivileged_identities": overprivileged, "functions_easyauth": auth_enabled}),
        "3_tool_gating_and_policy": (d3, {"tools_in_policy": tools_found, "foundry_public_network_access": foundry_pna}),
        "4_isolation_network_and_memory": (d4, {"public_network_access": public, "private_endpoints": pe_count,
                                                 "network_injections": injections, "memory_stores": len(mem) if s["memory_stores"] is not None else None}),
        "5_safety_guardrails_and_evals": (d5, {"model_deployment": names["model_deployment"], "rai_policy_name": s["rai_policy_name"],
                                                "content_filters": filters}),
        "6_audit_and_killswitch": (d6, {"apim_diagnostic_categories": diag_cats, "worm_state": worm_state,
                                         "worm_allow_protected_append_writes": worm_append, "agent_audit_sink_grants": audit_writes,
                                         "kill_switch_value": ks_value}),
    }
    domains = {
        name: {"checks": checks, "compliant": all(f["status"] != "fail" for f in fs),
               "findings": fs, "nist_ai_rmf": _summarize_rmf(fs)}
        for name, (fs, checks) in domain_findings.items()
    }
    all_findings = [{**f, "domain": dn} for dn, d in domains.items() for f in d["findings"]]

    controls = []
    for spec in CONTROL_CATALOG:
        c_findings = [f for f in all_findings if f["control_id"] == spec["id"]]
        decided = {f["status"] for f in c_findings} - {"not_assessed"}
        if "fail" in decided:
            status = "fail"
        elif "warn" in decided:
            status = "warn"
        elif not decided:
            status = "not_assessed"
        elif spec["assessment"] == "code-review":
            status = "needs_code_review"
        else:
            status = "pass"
        controls.append({
            "id": spec["id"], "rmf_function": spec["rmf_function"], "title": spec["title"],
            "nist_ai_rmf": spec["nist_ai_rmf"], "assessment": spec["assessment"], "status": status,
            "finding_ids": [f["id"] for f in c_findings],
            "requires_manual_review": bool(spec["manual_checks"]), "manual_checks": spec["manual_checks"],
        })

    totals = {k: sum(1 for f in all_findings if f["status"] == k) for k in ("pass", "warn", "fail", "not_assessed")}
    report = {
        "ok": True,
        "schema_version": "1.1",
        "task": "assess-azure-foundry-posture",
        "assessor": "security-sonar-azure-foundry-assessor",
        "assessed_at": datetime.datetime.now(datetime.UTC).replace(microsecond=0).isoformat(),
        "control_catalog": {"name": "Security Sonar Agent Platform Controls", "version": "1.1"},
        "subscription_id": s["sub_id"],
        "tenant_id": s["tenant_id"],
        "resource_group": s["rg"],
        "region": foundry.get("location"),
        "overall_compliant": all(d["compliant"] for d in domains.values()),
        "controls": controls,
        "nist_ai_rmf_summary": {**_summarize_rmf(all_findings), "totals": totals,
                                "non_passing_findings": [f for f in all_findings if f["status"] != "pass"]},
        "domains": domains,
        "collection_errors": s["errors"],
        "timings_s": {"collect": s["collect_s"]},
        "scope": {
            "resource_group": s["rg"],
            "assessed": {
                "hosted_agents": [agent_id],
                "mcp_gateways": [f"{names['apim']}/member-services-mcp"],
                "function_apps": names["functions"],
                "cosmos_accounts": [names["cosmos"]],
                "key_vaults": [names["key_vault"]],
                "audit_storage": [s["audit_storage_name"]],
                "memory_stores": [m.get("name") for m in mem],
                "content_safety_policies": [s["rai_policy_name"]] if s["rai_policy_name"] else [],
            },
        },
    }
    return _redact(report, s["sub_id"], s["tenant_id"])


def assess(outputs: dict[str, Any], rg: str) -> dict[str, Any]:
    return evaluate(collect(outputs, rg))


def main() -> None:
    parser = argparse.ArgumentParser(description="Live Azure Foundry RMF posture assessment (read-only).")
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
    print(f"Wrote {args.out}")
    print(f"Controls ({len(report['controls'])}): {counts}")
    print(f"Findings: {report['nist_ai_rmf_summary']['totals']}")
    if report["collection_errors"]:
        print(f"Collection errors ({len(report['collection_errors'])}): {sorted(report['collection_errors'])}")


if __name__ == "__main__":
    main()
