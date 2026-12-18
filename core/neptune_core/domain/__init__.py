"""Cloud-agnostic Neptune Healthcare domain logic (identical across all platforms)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Protocol

from neptune_core.security.tool_guard import MAX_REASON

SUMMARY_FIELDS = ("claimId", "serviceDate", "provider", "status", "memberOwes")


class MemberDataStore(Protocol):
    """Per-platform storage adapter (DynamoDB, Cosmos DB, Firestore, OCI NoSQL, Postgres)."""

    def list_claims(self, member_id: str) -> list[dict[str, Any]]: ...
    def get_claim(self, member_id: str, claim_id: str) -> dict[str, Any] | None: ...
    def get_member(self, member_id: str) -> dict[str, Any] | None: ...
    def get_plan(self, plan_id: str) -> dict[str, Any] | None: ...
    def create_appeal(self, appeal: dict[str, Any]) -> None: ...


def list_member_claims(store: MemberDataStore, member_id: str) -> tuple[int, dict[str, Any]]:
    items = store.list_claims(member_id)
    claims = [{k: c.get(k) for k in SUMMARY_FIELDS} for c in items]
    claims.sort(key=lambda c: c.get("serviceDate") or "", reverse=True)
    return 200, {"claims": claims}


def get_member_claim(
    store: MemberDataStore, member_id: str, claim_id: str
) -> tuple[int, dict[str, Any]]:
    cid = claim_id.strip()
    if not cid:
        return 400, {"statusCode": 400, "error": "claimId is required"}
    item = store.get_claim(member_id, cid)
    if not item:
        return 404, {"statusCode": 404, "error": "Claim not found"}
    return 200, {"claim": item}


def get_member_benefits(store: MemberDataStore, member_id: str) -> tuple[int, dict[str, Any]]:
    member = store.get_member(member_id)
    if not member:
        return 404, {"statusCode": 404, "error": "Member not found"}
    plan = store.get_plan(member["planId"])
    if not plan:
        return 404, {"statusCode": 404, "error": "Plan not found"}
    return 200, {"plan": plan}


def submit_member_appeal(
    store: MemberDataStore,
    member_id: str,
    claim_id: str,
    reason: str,
    *,
    gateway_request_id: str | None = None,
) -> tuple[int, dict[str, Any]]:
    cid = claim_id.strip()
    why = reason.strip()
    if not cid or not why or len(why) > MAX_REASON:
        msg = f"claimId and a reason of 1-{MAX_REASON} characters are required"
        return 400, {"statusCode": 400, "error": msg}
    if not store.get_claim(member_id, cid):
        return 404, {"statusCode": 404, "error": "Claim not found"}
    appeal = {
        "memberId": member_id,
        "appealId": f"APL-{uuid.uuid4().hex[:12].upper()}",
        "claimId": cid,
        "reason": why,
        "status": "RECEIVED",
        "createdAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "gatewayRequestId": gateway_request_id,
    }
    store.create_appeal(appeal)
    return 200, {"appeal": appeal}
