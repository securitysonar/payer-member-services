#!/usr/bin/env python3
"""Live M2 smoke test against a deployed Azure stack (SSC-06 & SSC-07).

Authenticates test-member-a (M1001), test-member-b (M1002), and optionally
test-member-noclaim via MSAL interactive / device-code flow (cached locally under
``.msal_cache/`` so Security Defaults / MFA on Entra ID Free are respected without
ROPC). Exercises:
  - MCP tools/list & tools/call across all four member tools
  - Cross-member claim/appeal non-disclosure (404)
  - Caller-supplied memberId argument stripping & x-member-token overwrite
  - Unlisted MCP tool denial (403) and missing member_id claim denial (403)
  - Unauthenticated & wrong-audience token rejection (401)
  - Direct Function App HTTP bypass rejection at EasyAuth (401)

Usage: uv run --no-project python scripts/smoke_m2.py [--outputs deploy-outputs.json]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import httpx
import msal

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUTS = REPO_ROOT / "deploy-outputs.json"
CACHE_DIR = REPO_ROOT / ".msal_cache"


def load_outputs(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise SystemExit(f"{path} not found; run scripts/deploy.sh first")
    return json.loads(path.read_text(encoding="utf-8"))


def acquire_member_token(
    *,
    tenant_id: str,
    client_id: str,
    upn: str,
    scope: str,
    cache_path: Path,
) -> str:
    """Acquire an Entra access token via MSAL token cache + device-code fallback."""
    cache = msal.SerializableTokenCache()
    if cache_path.exists():
        cache.deserialize(cache_path.read_text(encoding="utf-8"))

    app = msal.PublicClientApplication(
        client_id=client_id,
        authority=f"https://login.microsoftonline.com/{tenant_id}",
        token_cache=cache,
    )
    accounts = app.get_accounts(username=upn)
    result = app.acquire_token_silent([scope], account=accounts[0]) if accounts else None
    if not result:
        flow = app.initiate_device_flow(scopes=[scope])
        if "user_code" not in flow:
            raise RuntimeError(f"Failed to start device code flow for {upn}: {flow}")
        print(f"\nSign in as {upn} ({scope}):\n{flow['message']}\n")
        result = app.acquire_token_by_device_flow(flow)
    if "access_token" not in result:
        raise RuntimeError(f"Auth failed for {upn}: {result.get('error_description', result)}")

    if cache.has_state_changed:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(cache.serialize(), encoding="utf-8")
        cache_path.chmod(0o600)
    return str(result["access_token"])


def mcp_call(
    client: httpx.Client,
    url: str,
    method: str,
    params: dict[str, Any] | None = None,
    *,
    token: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any] | None]:
    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if extra_headers:
        headers.update(extra_headers)
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
    resp = client.post(url, json=payload, headers=headers)
    raw = resp.text.strip()
    if not raw:
        return resp.status_code, None
    if raw.startswith("event:") or raw.startswith("data:"):
        data_line = next((ln[5:].strip() for ln in raw.splitlines() if ln.startswith("data:")), "")
        return resp.status_code, json.loads(data_line) if data_line else None
    try:
        return resp.status_code, resp.json()
    except ValueError:
        return resp.status_code, None


def call_tool(
    client: httpx.Client,
    url: str,
    name: str,
    arguments: dict[str, Any],
    token: str,
    extra_headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any] | None]:
    status, msg = mcp_call(
        client,
        url,
        "tools/call",
        {"name": name, "arguments": arguments},
        token=token,
        extra_headers=extra_headers,
    )
    if msg is None:
        return status, None
    if "error" in msg:
        return status, {"rpc_error": msg["error"]}
    content = msg.get("result", {}).get("content", [])
    if content and isinstance(content[0].get("text"), str):
        try:
            return status, json.loads(content[0]["text"])
        except ValueError:
            return status, {"text": content[0]["text"]}
    return status, msg


def run_smoke(outputs: dict[str, Any], *, include_noclaim: bool = True) -> int:
    tenant_id = outputs["tenantId"]
    ui_app_id = outputs["uiAppId"]
    domain = outputs["defaultDomain"]
    mcp_url = outputs["mcpEndpointUrl"]
    claims_base_url = outputs["claimsBaseUrl"]

    tools_scope = f"{outputs['memberTokenAudience']}/Tools.Invoke"
    agent_scope = f"{outputs['agentTokenAudience']}/Member.Access"

    tok_a = acquire_member_token(
        tenant_id=tenant_id,
        client_id=ui_app_id,
        upn=f"test-member-a@{domain}",
        scope=tools_scope,
        cache_path=CACHE_DIR / "member-a.json",
    )
    tok_a_wrong_aud = acquire_member_token(
        tenant_id=tenant_id,
        client_id=ui_app_id,
        upn=f"test-member-a@{domain}",
        scope=agent_scope,
        cache_path=CACHE_DIR / "member-a.json",
    )
    tok_b = acquire_member_token(
        tenant_id=tenant_id,
        client_id=ui_app_id,
        upn=f"test-member-b@{domain}",
        scope=tools_scope,
        cache_path=CACHE_DIR / "member-b.json",
    )
    tok_noclaim = (
        acquire_member_token(
            tenant_id=tenant_id,
            client_id=ui_app_id,
            upn=f"test-member-noclaim@{domain}",
            scope=tools_scope,
            cache_path=CACHE_DIR / "member-noclaim.json",
        )
        if include_noclaim
        else None
    )

    results: list[tuple[str, bool, str]] = []

    def check(name: str, ok: bool, detail: str = "") -> None:
        results.append((name, ok, detail))
        print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail else ""))

    with httpx.Client(timeout=30.0) as client:
        status, listed = mcp_call(client, mcp_url, "tools/list", token=tok_a)
        names = sorted(t["name"] for t in (listed or {}).get("result", {}).get("tools", []))
        check(
            "tools/list shows the four tools",
            status == 200 and len(names) == 4,
            ", ".join(names),
        )

        _, r = call_tool(client, mcp_url, "list_claims", {}, tok_a)
        ids = sorted(c["claimId"] for c in (r or {}).get("claims", []))
        check("A lists only A's claims", ids == ["CLM-0001", "CLM-0002", "CLM-0003"], str(ids or r))

        _, r = call_tool(client, mcp_url, "get_claim", {"claimId": "CLM-0001"}, tok_a)
        check(
            "A reads A's claim",
            (r or {}).get("claim", {}).get("memberId") == "M1001",
            str(r)[:120],
        )

        _, r = call_tool(client, mcp_url, "get_claim", {"claimId": "CLM-0101"}, tok_a)
        check("A asking for B's claim gets 404", (r or {}).get("statusCode") == 404, str(r)[:120])

        _, r = call_tool(
            client,
            mcp_url,
            "get_claim",
            {"claimId": "CLM-0101", "memberId": "M1002"},
            tok_a,
            {"x-member-token": tok_b},
        )
        check(
            "A injecting memberId & B's x-member-token is overwritten",
            (r or {}).get("statusCode") == 404,
            str(r)[:120],
        )

        _, r = call_tool(client, mcp_url, "get_benefits", {}, tok_b)
        check(
            "B gets B's plan",
            (r or {}).get("plan", {}).get("planId") == "PLN-GOLD-PPO",
            str(r)[:80],
        )

        _, r = call_tool(
            client, mcp_url, "submit_appeal", {"claimId": "CLM-0002", "reason": "M2 smoke"}, tok_a
        )
        check("A appeals A's denied claim", "appeal" in (r or {}), str(r)[:120])

        _, r = call_tool(
            client, mcp_url, "submit_appeal", {"claimId": "CLM-0102", "reason": "M2 smoke"}, tok_a
        )
        check("A appealing B's claim gets 404", (r or {}).get("statusCode") == 404, str(r)[:120])

        status, _ = call_tool(client, mcp_url, "delete_everything", {}, tok_a)
        check("unlisted MCP tool is denied (403)", status == 403, f"HTTP {status}")

        status, _ = mcp_call(client, mcp_url, "tools/list")
        check("no token is rejected by APIM (401)", status == 401, f"HTTP {status}")

        status, _ = mcp_call(client, mcp_url, "tools/list", token=tok_a_wrong_aud)
        check(
            "wrong-audience token (agent aud) rejected by APIM (401)",
            status == 401,
            f"HTTP {status}",
        )

        if tok_noclaim:
            status, _ = mcp_call(client, mcp_url, "tools/list", token=tok_noclaim)
            check("user without member_id claim denied (403)", status == 403, f"HTTP {status}")

        # Direct HTTP call to func-claims bypassing APIM must fail closed at EasyAuth (401).
        direct_resp = client.post(
            f"{claims_base_url}/get_claim",
            json={"claimId": "CLM-0101"},
            headers={"x-gateway-request-id": "forged", "x-member-id": "M1002"},
        )
        check(
            "direct HTTP call to func-claims blocked by EasyAuth (401)",
            direct_resp.status_code == 401,
            f"HTTP {direct_resp.status_code}",
        )

    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    return 1 if failed else 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Live M2 smoke checks against Azure APIM MCP.")
    parser.add_argument("--outputs", type=Path, default=DEFAULT_OUTPUTS)
    parser.add_argument("--skip-noclaim", action="store_true")
    args = parser.parse_args()
    sys.exit(run_smoke(load_outputs(args.outputs), include_noclaim=not args.skip_noclaim))


if __name__ == "__main__":
    main()
