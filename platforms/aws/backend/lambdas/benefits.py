"""Benefits tool: get_benefits, for the calling member's own plan."""

import os
from typing import Any

import boto3
from gateway_identity import audit, resolve, result

ddb = boto3.resource("dynamodb")
members_table = ddb.Table(os.environ["MEMBERS_TABLE"])
plans_table = ddb.Table(os.environ["PLANS_TABLE"])


def handler(event: Any, context: Any) -> dict:
    gw, stop = resolve(event, context)
    if stop:
        return stop
    if gw["tool"] != "get_benefits":
        audit(gw, decision="unknown_tool")
        return result({"error": "Unknown tool"}, 400)
    member = members_table.get_item(Key={"memberId": gw["caller"]}).get("Item")
    if not member:
        audit(gw, decision="not_found")
        return result({"error": "Member not found"}, 404)
    plan = plans_table.get_item(Key={"planId": member["planId"]}).get("Item")
    if not plan:
        audit(gw, decision="not_found", planId=member["planId"])
        return result({"error": "Plan not found"}, 404)
    audit(gw, decision="allow", planId=member["planId"])
    return result({"plan": plan})
