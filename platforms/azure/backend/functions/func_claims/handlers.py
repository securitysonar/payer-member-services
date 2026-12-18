"""Claims handlers: list_claims and get_claim, strictly for the calling member.

Claims are partitioned by ``/memberId`` with item ``id == claimId``, so every
lookup runs under the caller's verified member ID: another member's claim is
always ``404 Claim not found``, never ``403``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from shared.cosmos import get_container, read_item_or_none, strip_cosmos_meta
from shared.gateway_identity import ToolResponse, audit, make_response, resolve

SUMMARY_FIELDS = ("claimId", "serviceDate", "provider", "status", "memberOwes")


def _claims_container(container: Any | None = None) -> Any:
    return container if container is not None else get_container("CLAIMS_CONTAINER", "Claims")


def handle_list_claims(
    headers: Mapping[str, str] | None,
    *,
    invocation_id: str | None,
    container: Any | None = None,
) -> ToolResponse:
    gw, stop = resolve(headers, tool="list_claims", invocation_id=invocation_id)
    if stop:
        return stop

    caller = gw["caller"]
    query = (
        "SELECT c.claimId, c.serviceDate, c.provider, c.status, c.memberOwes "
        "FROM c WHERE c.memberId = @memberId"
    )
    items = list(
        _claims_container(container).query_items(
            query=query,
            parameters=[{"name": "@memberId", "value": caller}],
            partition_key=caller,
        )
    )
    audit(gw, decision="allow", count=len(items))
    claims = [{k: strip_cosmos_meta(c).get(k) for k in SUMMARY_FIELDS} for c in items]
    claims.sort(key=lambda c: c.get("serviceDate") or "", reverse=True)
    return make_response({"claims": claims}, invocation_id=invocation_id)


def handle_get_claim(
    body: Mapping[str, Any] | None,
    headers: Mapping[str, str] | None,
    *,
    invocation_id: str | None,
    container: Any | None = None,
) -> ToolResponse:
    gw, stop = resolve(headers, tool="get_claim", invocation_id=invocation_id)
    if stop:
        return stop

    payload = body if isinstance(body, Mapping) else {}
    claim_id = str(payload.get("claimId", "")).strip()
    if not claim_id:
        audit(gw, decision="bad_request")
        return make_response({"error": "claimId is required"}, 400, invocation_id=invocation_id)

    item = read_item_or_none(_claims_container(container), claim_id, gw["caller"])
    if not item:
        audit(gw, decision="not_found", claimId=claim_id)
        return make_response({"error": "Claim not found"}, 404, invocation_id=invocation_id)

    audit(gw, decision="allow", claimId=claim_id)
    return make_response({"claim": item}, invocation_id=invocation_id)
