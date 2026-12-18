"""Claims tools: list_claims and get_claim, for the calling member only.

Claims are keyed by (memberId, claimId), so a lookup is always made under the
caller's member ID: another member's claim is "not found", never "forbidden".
"""

import os
from typing import Any

import boto3
from boto3.dynamodb.conditions import Key
from gateway_identity import audit, resolve, result

claims_table = boto3.resource("dynamodb").Table(os.environ["CLAIMS_TABLE"])

SUMMARY_FIELDS = ("claimId", "serviceDate", "provider", "status", "memberOwes")


def handler(event: Any, context: Any) -> dict:
    gw, stop = resolve(event, context)
    if stop:
        return stop
    event = event if isinstance(event, dict) else {}
    if gw["tool"] == "list_claims":
        return _list(gw)
    if gw["tool"] == "get_claim":
        return _get(gw, str(event.get("claimId", "")).strip())
    audit(gw, decision="unknown_tool")
    return result({"error": "Unknown tool"}, 400)


def _list(gw: dict) -> dict:
    items = claims_table.query(KeyConditionExpression=Key("memberId").eq(gw["caller"])).get(
        "Items", []
    )
    audit(gw, decision="allow", count=len(items))
    claims = [{k: c.get(k) for k in SUMMARY_FIELDS} for c in items]
    return result({"claims": sorted(claims, key=lambda c: c["serviceDate"] or "", reverse=True)})


def _get(gw: dict, claim_id: str) -> dict:
    if not claim_id:
        audit(gw, decision="bad_request")
        return result({"error": "claimId is required"}, 400)
    item = claims_table.get_item(Key={"memberId": gw["caller"], "claimId": claim_id}).get("Item")
    if not item:
        audit(gw, decision="not_found", claimId=claim_id)
        return result({"error": "Claim not found"}, 404)
    audit(gw, decision="allow", claimId=claim_id)
    return result({"claim": item})
