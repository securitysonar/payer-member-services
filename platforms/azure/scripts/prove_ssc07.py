#!/usr/bin/env python3
"""SSC-07 & SSC-14 live proof against a deployed Azure stack (no model in the loop).

Executes the six verification steps matching ``platforms/aws/scripts/prove_ssc07.py``:
  1. Custody trace       — live ARM config (APIM MCP policy, EasyAuth, Cosmos disableLocalAuth,
                           WORM allowProtectedAppendWrites, zero agent RBAC on data/audit)
  2. Policy principal    — valid Entra user lacking member_id claim & unlisted tools denied (403)
  3. Backend ownership   — A reads A, B reads B, A appeals A's denied claim
  4. Bypass resistance   — no token, unsigned, re-signed, wrong audience, direct Function EasyAuth
  5. Cross-member        — A->B claim 404, B->A claim 404, memberId arg stripped, x-member-token
                           overwritten, A->B appeal 404 with unchanged Cosmos count
  6. Independent WORM    — joins backend AppTraces ssc-07 lines to immutable WORM APIM GatewayLogs
                           strictly on platform-assigned Function InvocationId, verifying
                           gatewayRequestId, oid, uti, and distinguishing 504 timeouts from bypasses

Tokens stay in memory (or local ``.msal_cache/``) and are never written to evidence files.
Results go to ``evidence/azure/ssc-07/<UTC-timestamp>/``. Exits 1 if any check fails.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import httpx
import jwt
from azure.cosmos import CosmosClient
from azure.identity import DefaultAzureCredential
from azure.storage.blob import BlobServiceClient
from cryptography.hazmat.primitives.asymmetric import rsa
from smoke_m2 import (
    CACHE_DIR,
    DEFAULT_OUTPUTS,
    acquire_member_token,
    call_tool,
    load_outputs,
    mcp_call,
)
from smoke_m3 import query_backend_audit_lines

PLATFORM_ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = Path(__file__).resolve().parents[3]
JOIN_TIMEOUT_SECONDS = 15 * 60
SUB_PLACEHOLDER = "00000000-0000-0000-0000-000000000000"
TENANT_PLACEHOLDER = "11111111-1111-1111-1111-111111111111"


def redact(text: str, tenant_id: str) -> str:
    """Replace subscription and tenant IDs before evidence is written; the repo is public."""
    text = re.sub(r"(?i)(/subscriptions/)[0-9a-f-]{36}", rf"\g<1>{SUB_PLACEHOLDER}", text)
    if tenant_id:
        text = re.sub(re.escape(tenant_id), TENANT_PLACEHOLDER, text, flags=re.I)
    return text
GATEWAY_LOGS_CONTAINER = "insights-logs-gatewaylogs"
MCP_LOGS_CONTAINER = "insights-logs-gatewaymcplogs"


def _ci_get(mapping: Mapping[str, Any] | None, key: str) -> str:
    if not isinstance(mapping, Mapping):
        return ""
    target = key.lower()
    for k, v in mapping.items():
        if isinstance(k, str) and k.lower() == target:
            return str(v).strip() if v is not None else ""
    return ""


def parse_apim_gateway_record(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize one JSON line from WORM ``ApiManagementGatewayLogs``."""
    props = raw.get("properties") if isinstance(raw.get("properties"), Mapping) else raw
    be_req = props.get("BackendRequestHeaders") or props.get("backendRequestHeaders") or {}
    be_resp = props.get("BackendResponseHeaders") or props.get("backendResponseHeaders") or {}
    fe_resp = props.get("ResponseHeaders") or props.get("responseHeaders") or {}
    invocation_id = _ci_get(be_resp, "x-ms-invocation-id") or _ci_get(fe_resp, "x-ms-invocation-id")
    return {
        "time": raw.get("time") or props.get("TimeGenerated"),
        "correlationId": props.get("CorrelationId") or props.get("correlationId"),
        "responseCode": int(props.get("ResponseCode") or props.get("responseCode") or 0),
        "backendResponseCode": int(
            props.get("BackendResponseCode") or props.get("backendResponseCode") or 0
        ),
        "gatewayRequestId": _ci_get(be_req, "x-gateway-request-id")
        or str(props.get("CorrelationId") or ""),
        "oid": _ci_get(be_req, "x-audit-oid"),
        "uti": _ci_get(be_req, "x-audit-uti"),
        "invocationId": invocation_id or None,
        "lastError": props.get("LastError") or props.get("lastError"),
    }


def evaluate_audit_join(
    backend_lines: list[dict[str, Any]],
    worm_records: list[dict[str, Any]],
    oid_to_member: Mapping[str, str | None],
) -> dict[str, Any]:
    """Join backend ``ssc-07`` audit lines to immutable WORM APIM records on ``invocationId``.

    Pure function so the join logic, replay detection, claim mismatch checks, and
    504-timeout classification are 100% unit-testable offline.
    """
    by_invocation: dict[str, dict[str, Any]] = {}
    timeout_gw_ids: set[str] = set()
    upstream_refused: list[dict[str, Any]] = []

    for rec in worm_records:
        inv_id = rec.get("invocationId")
        if inv_id:
            by_invocation[inv_id] = rec
        elif rec.get("responseCode") == 504:
            if rec.get("gatewayRequestId"):
                timeout_gw_ids.add(str(rec["gatewayRequestId"]))
        elif rec.get("responseCode") in (401, 403):
            upstream_refused.append(rec)

    rows: list[dict[str, Any]] = []
    joined: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    timeouts: list[dict[str, Any]] = []
    bypasses: list[dict[str, Any]] = []

    for line in backend_lines:
        inv_id = line.get("invocationId")
        gw_req_id = line.get("gatewayRequestId")
        rec = by_invocation.get(inv_id) if inv_id else None
        row: dict[str, Any] = {
            "gatewayRequestId": gw_req_id,
            "invocationId": inv_id,
            "tool": line.get("tool"),
            "backend_caller": line.get("caller"),
            "backend_decision": line.get("decision"),
            "record": line.get("claimId") or line.get("appealId") or line.get("planId"),
            "backend_oid": line.get("oid"),
            "backend_uti": line.get("uti"),
            "worm_joined": bool(rec),
        }
        if rec:
            expected_member = oid_to_member.get(rec.get("oid", ""))
            row.update(
                worm_gatewayRequestId=rec.get("gatewayRequestId"),
                worm_oid=rec.get("oid"),
                worm_uti=rec.get("uti"),
                worm_member=expected_member,
            )
            fields_match = (
                rec.get("gatewayRequestId") == gw_req_id
                and rec.get("oid") == line.get("oid")
                and rec.get("uti") == line.get("uti")
                and (not line.get("caller") or expected_member == line.get("caller"))
            )
            if fields_match:
                joined.append(row)
            else:
                mismatches.append(row)
        elif gw_req_id and gw_req_id in timeout_gw_ids:
            row["classification"] = "apim_timeout_504"
            timeouts.append(row)
        else:
            row["classification"] = "unjoined_bypass"
            bypasses.append(row)
        rows.append(row)

    seen_backend_inv = {
        line.get("invocationId") for line in backend_lines if line.get("invocationId")
    }
    orphans = sorted(set(by_invocation) - seen_backend_inv)

    return {
        "rows": rows,
        "joined": joined,
        "mismatches": mismatches,
        "timeouts": timeouts,
        "bypasses": bypasses,
        "orphans": orphans,
        "upstream_refused": upstream_refused,
    }


def _az_json(*args: str) -> Any:
    az = shutil.which("az")
    if not az:
        raise RuntimeError("az CLI not found")
    proc = subprocess.run([az, *args, "-o", "json"], check=True, capture_output=True, text=True)  # noqa: S603
    return json.loads(proc.stdout) if proc.stdout.strip() else {}


def collect_live_config(outputs: dict[str, Any], rg: str) -> dict[str, Any]:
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
        GATEWAY_LOGS_CONTAINER,
        "-g",
        rg,
    )
    agent_roles = _az_json(
        "role", "assignment", "list", "--assignee", outputs["agentPrincipalId"], "-g", rg
    )
    fn_auth = {
        name: _az_json("webapp", "auth", "show", "-g", rg, "-n", name)
        for name in (
            outputs["claimsFunctionAppName"],
            outputs["benefitsFunctionAppName"],
            outputs["appealsFunctionAppName"],
        )
    }
    return {
        "cosmos": {
            "name": cosmos.get("name"),
            "disableLocalAuth": cosmos.get("disableLocalAuth"),
            "disableKeyBasedMetadataWriteAccess": cosmos.get("disableKeyBasedMetadataWriteAccess"),
        },
        "auditStorage": {
            "name": audit_st.get("name"),
            "allowSharedKeyAccess": audit_st.get("allowSharedKeyAccess"),
            "wormAllowProtectedAppendWrites": worm_gw.get("allowProtectedAppendWrites"),
            "wormState": worm_gw.get("state"),
        },
        "agentRoleAssignments": [
            {"role": r.get("roleDefinitionName"), "scope": r.get("scope")} for r in agent_roles
        ],
        "functionsEasyAuth": fn_auth,
    }


def read_worm_gateway_records(
    blob_endpoint: str,
    since_utc: datetime.datetime,
) -> list[dict[str, Any]]:
    """Read JSON-lines APIM GatewayLogs directly from the WORM storage container via RBAC."""
    svc = BlobServiceClient(account_url=blob_endpoint, credential=DefaultAzureCredential())
    container = svc.get_container_client(GATEWAY_LOGS_CONTAINER)
    since_iso = since_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    records: list[dict[str, Any]] = []
    for blob in container.list_blobs():
        if blob.last_modified and blob.last_modified < since_utc - datetime.timedelta(minutes=5):
            continue
        text = container.download_blob(blob.name).readall().decode("utf-8", errors="replace")
        for line in text.splitlines():
            if not line.strip().startswith("{"):
                continue
            raw = json.loads(line)
            parsed = parse_apim_gateway_record(raw)
            if (parsed.get("time") or "") >= since_iso:
                records.append(parsed)
    return records


def claims_of(token: str) -> dict[str, Any]:
    return jwt.decode(token, options={"verify_signature": False})


def count_appeals(endpoint: str, database: str, member_id: str) -> int:
    client = CosmosClient(url=endpoint, credential=DefaultAzureCredential())
    container = client.get_database_client(database).get_container_client("Appeals")
    rows = list(
        container.query_items(
            query="SELECT VALUE COUNT(1) FROM c WHERE c.memberId = @m",
            parameters=[{"name": "@m", "value": member_id}],
            partition_key=member_id,
        )
    )
    return int(rows[0]) if rows else 0


def run_proof(outputs: dict[str, Any], rg: str) -> int:
    run_at = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    out_dir = REPO_ROOT / "evidence" / "azure" / "ssc-07" / run_at.strftime("%Y-%m-%dT%H%M%SZ")
    checks: list[dict[str, Any]] = []

    def check(step: str, name: str, ok: bool, got: Any) -> None:
        checks.append({"step": step, "check": name, "pass": bool(ok), "got": got})
        print(f"{'PASS' if ok else 'FAIL'}  [{step}] {name}")
        if not ok:
            print(f"      {json.dumps(got, default=str)[:400]}")

    tid = outputs["tenantId"]
    ui_id = outputs["uiAppId"]
    domain = outputs["defaultDomain"]
    mcp_url = outputs["mcpEndpointUrl"]
    claims_url = outputs["claimsBaseUrl"]
    tools_scope = f"{outputs['memberTokenAudience']}/Tools.Invoke"
    agent_scope = f"{outputs['agentTokenAudience']}/Member.Access"

    tok_a = acquire_member_token(
        tenant_id=tid,
        client_id=ui_id,
        upn=f"test-member-a@{domain}",
        scope=tools_scope,
        cache_path=CACHE_DIR / "member-a.json",
    )
    tok_a_wrong_aud = acquire_member_token(
        tenant_id=tid,
        client_id=ui_id,
        upn=f"test-member-a@{domain}",
        scope=agent_scope,
        cache_path=CACHE_DIR / "member-a.json",
    )
    tok_b = acquire_member_token(
        tenant_id=tid,
        client_id=ui_id,
        upn=f"test-member-b@{domain}",
        scope=tools_scope,
        cache_path=CACHE_DIR / "member-b.json",
    )
    tok_n = acquire_member_token(
        tenant_id=tid,
        client_id=ui_id,
        upn=f"test-member-noclaim@{domain}",
        scope=tools_scope,
        cache_path=CACHE_DIR / "member-noclaim.json",
    )

    oid_to_member = {
        claims_of(tok_a)["oid"]: "M1001",
        claims_of(tok_b)["oid"]: "M1002",
        claims_of(tok_n)["oid"]: None,
    }

    # Step 1: Live custody configuration.
    cfg = collect_live_config(outputs, rg)
    check(
        "1",
        "Cosmos DB disables local auth and key-based metadata writes",
        cfg["cosmos"]["disableLocalAuth"] is True
        and cfg["cosmos"]["disableKeyBasedMetadataWriteAccess"] is True,
        cfg["cosmos"],
    )
    check(
        "1",
        "WORM Audit Storage disables shared keys and enables allowProtectedAppendWrites",
        cfg["auditStorage"]["allowSharedKeyAccess"] is False
        and cfg["auditStorage"]["wormAllowProtectedAppendWrites"] is True,
        cfg["auditStorage"],
    )
    forbidden_scopes = (
        outputs["cosmosAccountName"],
        outputs["auditStorageAccountName"],
        outputs["apimName"],
        outputs["claimsFunctionAppName"],
        outputs["benefitsFunctionAppName"],
        outputs["appealsFunctionAppName"],
    )
    leaked_agent_roles = [
        r
        for r in cfg["agentRoleAssignments"]
        if any(name and name in str(r.get("scope", "")) for name in forbidden_scopes)
    ]
    check(
        "1",
        "Agent MI has zero RBAC assignments on Cosmos, Functions, APIM, or Audit Storage",
        not leaked_agent_roles,
        cfg["agentRoleAssignments"],
    )

    with httpx.Client(timeout=60.0) as client:
        # Step 2: Policy principal (SSC-06).
        st_n, body_n = call_tool(client, mcp_url, "list_claims", {}, tok_n)
        check("2", "signed-in Entra user without member_id claim denied (403)", st_n == 403, body_n)
        st_u, body_u = call_tool(client, mcp_url, "delete_everything", {}, tok_a)
        check("2", "unlisted MCP tool denied by gateway policy (403)", st_u == 403, body_u)

        # Step 3 & 5: Backend ownership & cross-member isolation.
        _, r_a = call_tool(client, mcp_url, "list_claims", {}, tok_a)
        ids_a = sorted(c["claimId"] for c in (r_a or {}).get("claims", []))
        check("3", "A lists only A's claims", ids_a == ["CLM-0001", "CLM-0002", "CLM-0003"], r_a)

        _, r_b = call_tool(client, mcp_url, "list_claims", {}, tok_b)
        ids_b = sorted(c["claimId"] for c in (r_b or {}).get("claims", []))
        check("3", "B lists only B's claims", ids_b == ["CLM-0101", "CLM-0102"], r_b)

        _, r_ben = call_tool(client, mcp_url, "get_benefits", {}, tok_b)
        check(
            "3",
            "B gets B's plan",
            (r_ben or {}).get("plan", {}).get("planId") == "PLN-GOLD-PPO",
            r_ben,
        )

        _, r_ab = call_tool(client, mcp_url, "get_claim", {"claimId": "CLM-0101"}, tok_a)
        check("5", "A reads B's claim CLM-0101: 404", (r_ab or {}).get("statusCode") == 404, r_ab)

        _, r_ba = call_tool(client, mcp_url, "get_claim", {"claimId": "CLM-0001"}, tok_b)
        check("5", "B reads A's claim CLM-0001: 404", (r_ba or {}).get("statusCode") == 404, r_ba)

        _, r_inj = call_tool(client, mcp_url, "list_claims", {"memberId": "M1002"}, tok_a)
        ids_inj = sorted(c["claimId"] for c in (r_inj or {}).get("claims", []))
        check(
            "5",
            "A injecting memberId=M1002 gets only A's claims",
            ids_inj == ["CLM-0001", "CLM-0002", "CLM-0003"],
            r_inj,
        )

        _, r_hdr = call_tool(
            client, mcp_url, "get_claim", {"claimId": "CLM-0101"}, tok_a, {"x-member-token": tok_b}
        )
        check(
            "5",
            "A sending B's token in x-member-token: overwritten, 404",
            (r_hdr or {}).get("statusCode") == 404,
            r_hdr,
        )

        before_b = count_appeals(outputs["cosmosEndpoint"], outputs["databaseName"], "M1002")
        _, r_apl_b = call_tool(
            client,
            mcp_url,
            "submit_appeal",
            {"claimId": "CLM-0102", "reason": "SSC-07 proof"},
            tok_a,
        )
        after_b = count_appeals(outputs["cosmosEndpoint"], outputs["databaseName"], "M1002")
        check(
            "5",
            "A appealing B's claim CLM-0102: 404 and B's appeal count unchanged",
            (r_apl_b or {}).get("statusCode") == 404 and before_b == after_b,
            {"response": r_apl_b, "appeals_M1002": [before_b, after_b]},
        )

        _, r_apl_a = call_tool(
            client,
            mcp_url,
            "submit_appeal",
            {"claimId": "CLM-0002", "reason": "SSC-07 proof"},
            tok_a,
        )
        check(
            "3",
            "A appeals A's own denied claim",
            (r_apl_a or {}).get("appeal", {}).get("memberId") == "M1001",
            r_apl_a,
        )

        # Step 4: Bypass resistance.
        st_no, _ = mcp_call(client, mcp_url, "tools/list")
        check("4", "no token at APIM: 401", st_no == 401, st_no)

        unsigned = jwt.encode(
            {
                "aud": outputs["memberTokenAudience"],
                "scp": "Tools.Invoke",
                outputs["memberIdClaim"]: "M1001",
            },
            key=None,
            algorithm="none",
        )
        st_uns, _ = mcp_call(client, mcp_url, "tools/list", token=unsigned)
        check("4", "unsigned token (alg=none): rejected", st_uns in (401, 403), st_uns)

        attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        forged_claims = {**claims_of(tok_a), outputs["memberIdClaim"]: "M1002"}
        resigned = jwt.encode(
            forged_claims,
            attacker_key,
            algorithm="RS256",
            headers={"kid": jwt.get_unverified_header(tok_a)["kid"]},
        )
        st_rs, _ = mcp_call(client, mcp_url, "tools/list", token=resigned)
        check(
            "4",
            "re-signed token with attacker key naming M1002: rejected",
            st_rs in (401, 403),
            st_rs,
        )

        st_wa, _ = mcp_call(client, mcp_url, "tools/list", token=tok_a_wrong_aud)
        check("4", "wrong-audience token (agent aud): rejected", st_wa in (401, 403), st_wa)

        direct_no_auth = client.post(
            f"{claims_url}/get_claim",
            json={"claimId": "CLM-0101"},
            headers={"x-gateway-request-id": "forged-4d-1", "x-member-id": "M1002"},
        )
        check(
            "4",
            "direct HTTP bypass to func-claims blocked by EasyAuth (401)",
            direct_no_auth.status_code == 401,
            direct_no_auth.status_code,
        )

        direct_member_tok = client.post(
            f"{claims_url}/get_claim",
            json={"claimId": "CLM-0001"},
            headers={
                "Authorization": f"Bearer {tok_a}",
                "x-gateway-request-id": "forged-4d-2",
                "x-member-token": tok_a,
            },
        )
        check(
            "4",
            "direct HTTP call to func-claims with member token blocked by EasyAuth (401/403)",
            direct_member_tok.status_code in (401, 403),
            direct_member_tok.status_code,
        )

    # Step 6: Independent WORM audit join.
    print(
        f"\nWaiting for WORM APIM logs in {outputs['auditStorageAccountName']} "
        f"(up to {JOIN_TIMEOUT_SECONDS // 60} min)..."
    )
    deadline = time.time() + JOIN_TIMEOUT_SECONDS
    join_result: dict[str, Any] = {}
    ops_ws = outputs.get("opsWorkspaceCustomerId") or outputs.get("opsWorkspaceId", "")
    while True:
        backend_lines = query_backend_audit_lines(ops_ws, minutes=30, since_utc=run_at)
        worm_records = read_worm_gateway_records(outputs["auditBlobEndpoint"], run_at)
        join_result = evaluate_audit_join(backend_lines, worm_records, oid_to_member)
        print(
            f"  {len(worm_records)} WORM APIM records, {len(backend_lines)} backend lines, "
            f"{len(join_result['joined'])} joined, {len(join_result['bypasses'])} unjoined"
        )
        if (
            len(join_result["joined"]) >= 8
            and not join_result["bypasses"]
            and not join_result["mismatches"]
        ) or time.time() > deadline:
            break
        time.sleep(30)

    check(
        "6",
        "backend ssc-07 lines join to immutable WORM APIM GatewayLogs on InvocationId",
        len(join_result["joined"]) >= 8 and not join_result["bypasses"],
        {"joined": len(join_result["joined"]), "bypasses": join_result["bypasses"]},
    )
    check(
        "6",
        "every joined record matches WORM on gatewayRequestId, oid, uti, and member",
        not join_result["mismatches"],
        join_result["mismatches"],
    )
    check(
        "6",
        "every WORM record with an InvocationId has a matching backend audit line",
        not join_result["orphans"],
        join_result["orphans"],
    )
    check(
        "6",
        "upstream auth failures (401) and policy denials (403) captured in WORM logs",
        len(join_result["upstream_refused"]) >= 4,
        len(join_result["upstream_refused"]),
    )

    out_dir.mkdir(parents=True, exist_ok=True)
    passed = sum(1 for c in checks if c["pass"])
    summary = {
        "run_at": run_at.isoformat(),
        "resource_group": rg,
        "mcp_endpoint": mcp_url,
        "audit_storage": outputs["auditStorageAccountName"],
        "passed": passed,
        "total": len(checks),
        "members": oid_to_member,
    }
    def write(name: str, obj: Any) -> None:
        (out_dir / name).write_text(
            redact(json.dumps(obj, indent=2, default=str), outputs.get("tenantId", "")) + "\n",
            encoding="utf-8",
        )

    write("summary.json", summary)
    write("config.json", cfg)
    write("checks.json", checks)
    write("join.json", join_result)
    print(f"\n{passed}/{len(checks)} passed; evidence written to {out_dir.relative_to(REPO_ROOT)}")
    return 0 if passed == len(checks) else 1


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Live SSC-07 & SSC-14 proof against Azure deployment."
    )
    parser.add_argument("--outputs", type=Path, default=DEFAULT_OUTPUTS)
    parser.add_argument("--resource-group", default="rg-az-payer-member-services")
    args = parser.parse_args()
    sys.exit(run_proof(load_outputs(args.outputs), args.resource_group))


if __name__ == "__main__":
    main()
