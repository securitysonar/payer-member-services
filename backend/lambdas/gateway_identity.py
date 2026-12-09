"""Caller identity for calls from the AgentCore Gateway (SSC-07).

An AgentCore Gateway Lambda target receives request metadata in
``context.client_context.custom``: the tool name, the Gateway request ID and
any headers the target allowlists. The Gateway's request interceptor sets
``x-member-id`` from the member's verified ID token, overwriting any value the
caller sent, and the target allowlists only that header.

These functions serve the Gateway only. An invocation without Gateway metadata
is refused. Note that a caller with ``lambda:InvokeFunction`` can supply its own
client context, so this check is not a security boundary on its own: who may
invoke the functions is limited in IAM, and M2 revisits how the backend
authenticates the member.

Every call logs one JSON line whose ``requestId`` is the Gateway request ID,
so each read can be joined to the CloudTrail ``InvokeGateway`` event that
records the verified user.
"""

import json
from decimal import Decimal
from typing import Any

CALLER_HEADER = "x-member-id"


def gateway_call(context: Any) -> dict | None:
    """Return {caller, request_id, tool} for a Gateway invocation, else None."""
    client_context = getattr(context, "client_context", None)
    custom = getattr(client_context, "custom", None) if client_context else None
    if not isinstance(custom, dict) or "bedrockAgentCoreToolName" not in custom:
        return None
    headers = custom.get("bedrockAgentCorePropagatedHeaders") or {}
    if isinstance(headers, str):
        try:
            headers = json.loads(headers)
        except json.JSONDecodeError:
            headers = {}
    if not isinstance(headers, dict):
        headers = {}
    caller = next(
        (v for k, v in headers.items() if isinstance(k, str) and k.lower() == CALLER_HEADER),
        "",
    )
    tool = custom.get("bedrockAgentCoreToolName")
    return {
        "caller": caller.strip() if isinstance(caller, str) else "",
        "request_id": custom.get("bedrockAgentCoreAwsRequestId"),
        # Gateway tool names are "<target>___<tool>"; keep the tool part.
        "tool": tool.split("___")[-1] if isinstance(tool, str) else None,
    }


def audit(gw: dict, **fields: Any) -> None:
    """One JSON line per call: request ID, tool, caller, what was asked, decision."""
    line = {
        "audit": "ssc-07",
        "requestId": gw["request_id"],
        "tool": gw["tool"],
        "caller": gw["caller"] or None,
        **fields,
    }
    print(json.dumps(line, default=str))


def _plain(value: Any) -> Any:
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def result(body: dict, status: int = 200) -> dict:
    """Tool result. Errors carry statusCode and error."""
    if status >= 400:
        body = {"statusCode": status, **body}
    return _plain(body)


def refuse_non_gateway(context: Any) -> dict:
    print(
        json.dumps(
            {
                "audit": "ssc-07",
                "requestId": getattr(context, "aws_request_id", None),
                "tool": None,
                "caller": None,
                "decision": "not_gateway",
            }
        )
    )
    return {"statusCode": 403, "error": "Not authorized"}


def resolve(event: Any, context: Any) -> tuple[dict | None, dict | None]:
    """Common entry checks. Returns (gw, None) to proceed or (None, response) to stop."""
    gw = gateway_call(context)
    if gw is None:
        return None, refuse_non_gateway(context)
    if not gw["caller"]:
        audit(gw, decision="no_caller")
        return None, result({"error": "Not authenticated"}, 401)
    return gw, None
