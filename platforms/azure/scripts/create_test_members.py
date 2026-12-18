#!/usr/bin/env python3
"""Create synthetic Entra ID test members and set admin-only ``member_id`` claims.

Creates:
  - test-member-a@<domain>  -> M1001
  - test-member-b@<domain>  -> M1002
  - test-member-c@<domain>  -> M1003
  - test-member-noclaim@<domain> -> (no member_id claim, for SSC-06 negative tests)

Password comes from ``DEMO_PASSWORD`` if set, otherwise a generated strong password
printed once (never written to disk). Re-running updates the extension claim and
resets the password. Use ``--cleanup`` to delete the synthetic test users.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import string
from pathlib import Path
from typing import Any

from setup_entra import DEFAULT_OUTPUTS, GraphClient

MEMBERS: dict[str, str | None] = {
    "test-member-a": "M1001",
    "test-member-b": "M1002",
    "test-member-c": "M1003",
    "test-member-noclaim": None,
}


def generate_password() -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(18)) + "aA1!"


def find_user(graph: GraphClient, upn: str) -> dict[str, Any] | None:
    resp = graph.request(
        "GET",
        "/users",
        params={"$filter": f"userPrincipalName eq '{upn}'"},
    )
    users = resp.get("value", [])
    return users[0] if users else None


def ensure_test_members(
    graph: GraphClient,
    *,
    domain: str,
    claim_name: str,
    password: str,
    extra_claim_names: list[str] | None = None,
) -> list[dict[str, str | None]]:
    all_claims = [claim_name, *(c for c in (extra_claim_names or []) if c and c != claim_name)]
    provisioned: list[dict[str, str | None]] = []
    for nickname, member_id in MEMBERS.items():
        upn = f"{nickname}@{domain}"
        user = find_user(graph, upn)
        ext_payload: dict[str, Any] = {c: member_id for c in all_claims}
        if user is None:
            body: dict[str, Any] = {
                "accountEnabled": True,
                "displayName": f"Neptune {nickname}",
                "mailNickname": nickname,
                "userPrincipalName": upn,
                "passwordProfile": {
                    "forceChangePasswordNextSignIn": False,
                    "password": password,
                },
                **({c: member_id for c in all_claims} if member_id is not None else {}),
            }
            user = graph.request("POST", "/users", json_body=body)
        else:
            graph.request(
                "PATCH",
                f"/users/{user['id']}",
                json_body={
                    "passwordProfile": {
                        "forceChangePasswordNextSignIn": False,
                        "password": password,
                    },
                    **ext_payload,
                },
            )
        provisioned.append({"upn": upn, "oid": user["id"], "memberId": member_id})
    return provisioned


def cleanup_test_members(graph: GraphClient, *, domain: str) -> list[str]:
    deleted: list[str] = []
    for nickname in MEMBERS:
        upn = f"{nickname}@{domain}"
        user = find_user(graph, upn)
        if user:
            graph.request("DELETE", f"/users/{user['id']}")
            deleted.append(upn)
    return deleted


def main() -> None:
    parser = argparse.ArgumentParser(description="Provision synthetic Entra ID test members.")
    parser.add_argument("--outputs", type=Path, default=DEFAULT_OUTPUTS)
    parser.add_argument("--cleanup", action="store_true")
    args = parser.parse_args()

    if not args.outputs.exists():
        parser.error(f"{args.outputs} not found; run scripts/setup_entra.py first")

    outputs = json.loads(args.outputs.read_text(encoding="utf-8"))
    domain = outputs["defaultDomain"]
    claim_name = outputs["memberIdClaim"]
    agent_claim_name = outputs.get("agentMemberIdClaim", "")

    graph = GraphClient()
    if args.cleanup:
        deleted = cleanup_test_members(graph, domain=domain)
        print(json.dumps({"deletedUsers": deleted}, indent=2))
        return

    password = os.environ.get("DEMO_PASSWORD") or generate_password()
    users = ensure_test_members(
        graph,
        domain=domain,
        claim_name=claim_name,
        password=password,
        extra_claim_names=[agent_claim_name] if agent_claim_name else None,
    )
    for u in users:
        print(f"{u['upn']}  ({u['memberId'] or 'NO CLAIM'})  oid={u['oid']}")
    if not os.environ.get("DEMO_PASSWORD"):
        print(f"\nPassword for synthetic test users (shown once): {password}")


if __name__ == "__main__":
    main()
