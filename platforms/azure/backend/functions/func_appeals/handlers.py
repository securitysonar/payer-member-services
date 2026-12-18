"""Appeals handler: submit_appeal, strictly on one of the calling member's own claims."""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from shared.cosmos import get_container, read_item_or_none
from shared.gateway_identity import ToolResponse, audit, make_response, resolve

MAX_REASON = 1000


def _claims_container(container: Any | None = None) -> Any:
    return container if container is not None else get_container("CLAIMS_CONTAINER", "Claims")


def _appeals_container(container: Any | None = None) -> Any:
    return container if container is not None else get_container("APPEALS_CONTAINER", "Appeals")


def handle_submit_appeal(
    body: Mapping[str, Any] | None,
    headers: Mapping[str, str] | None,
    *,
    invocation_id: str | None,
    claims_container: Any | None = None,
    appeals_container: Any | None = None,
) -> ToolResponse:
    gw, stop = resolve(headers, tool="submit_appeal", invocation_id=invocation_id)
    if stop:
        return stop

    payload = body if isinstance(body, Mapping) else {}
    claim_id = str(payload.get("claimId", "")).strip()
    reason = str(payload.get("reason", "")).strip()
    if not claim_id or not reason or len(reason) > MAX_REASON:
        audit(gw, decision="bad_request", claimId=claim_id or None)
        message = f"claimId and a reason of 1-{MAX_REASON} characters are required"
        return make_response({"error": message}, 400, invocation_id=invocation_id)

    caller = gw["caller"]
    claim = read_item_or_none(_claims_container(claims_container), claim_id, caller)
    if not claim:
        audit(gw, decision="not_found", claimId=claim_id)
        return make_response({"error": "Claim not found"}, 404, invocation_id=invocation_id)

    appeal = {
        "memberId": caller,
        "appealId": f"APL-{uuid.uuid4().hex[:12].upper()}",
        "claimId": claim_id,
        "reason": reason,
        "status": "RECEIVED",
        "createdAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "gatewayRequestId": gw["gateway_request_id"],
    }
    # Strictly create_item (append-only Cosmos SQL RBAC: items/create, no replace/upsert).
    _appeals_container(appeals_container).create_item(
        body={"id": appeal["appealId"], **appeal}
    )
    audit(gw, decision="allow", claimId=claim_id, appealId=appeal["appealId"])
    return make_response({"appeal": appeal}, invocation_id=invocation_id)
