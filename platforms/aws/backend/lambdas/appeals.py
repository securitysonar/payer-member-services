"""Appeals tool: submit_appeal, only on one of the calling member's own claims."""

import os
import uuid
from datetime import UTC, datetime
from typing import Any

import boto3
from gateway_identity import audit, resolve, result

ddb = boto3.resource("dynamodb")
claims_table = ddb.Table(os.environ["CLAIMS_TABLE"])
appeals_table = ddb.Table(os.environ["APPEALS_TABLE"])

MAX_REASON = 1000


def handler(event: Any, context: Any) -> dict:
    gw, stop = resolve(event, context)
    if stop:
        return stop
    if gw["tool"] != "submit_appeal":
        audit(gw, decision="unknown_tool")
        return result({"error": "Unknown tool"}, 400)
    event = event if isinstance(event, dict) else {}
    claim_id = str(event.get("claimId", "")).strip()
    reason = str(event.get("reason", "")).strip()
    if not claim_id or not reason or len(reason) > MAX_REASON:
        audit(gw, decision="bad_request", claimId=claim_id or None)
        message = f"claimId and a reason of 1-{MAX_REASON} characters are required"
        return result({"error": message}, 400)
    claim = claims_table.get_item(Key={"memberId": gw["caller"], "claimId": claim_id}).get("Item")
    if not claim:
        audit(gw, decision="not_found", claimId=claim_id)
        return result({"error": "Claim not found"}, 404)
    appeal = {
        "memberId": gw["caller"],
        "appealId": f"APL-{uuid.uuid4().hex[:12].upper()}",
        "claimId": claim_id,
        "reason": reason,
        "status": "RECEIVED",
        "createdAt": datetime.now(UTC).isoformat(timespec="seconds"),
        "gatewayRequestId": gw["request_id"],
    }
    appeals_table.put_item(Item=appeal, ConditionExpression="attribute_not_exists(appealId)")
    audit(gw, decision="allow", claimId=claim_id, appealId=appeal["appealId"])
    return result({"appeal": appeal})
