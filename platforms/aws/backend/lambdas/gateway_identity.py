"""Who is calling, for calls from the AgentCore Gateway (SSC-07).

The member comes only from the ID token in ``x-member-token``, which each
function verifies itself (``member_token.verify``). The Gateway's interceptor
puts the token there, overwriting any value the caller sent, and each target
allowlists only that header.

Gateway metadata in ``context.client_context.custom`` (tool name, request ID)
is used for routing and the audit line only. A caller with
``lambda:InvokeFunction`` can forge it, so it grants nothing: a forged call
still needs a token Cognito signed for the member, and it has no matching
CloudTrail ``InvokeGateway`` event, which the SSC-07 join reports.

Every call logs one JSON line with the Gateway request ID, the Lambda request
ID, and the token's ``sub`` and ``jti``. CloudTrail's ``InvokeGateway`` record
has the same Gateway request ID, ``sub`` and ``jti``, and lists the Lambda
request ID in ``downstreamRequestIds``, so each read joins to the verified user.
"""

import json
from decimal import Decimal
from typing import Any

from member_token import MEMBER_CLAIM, TOKEN_HEADER, InvalidMemberToken, verify


def gateway_call(context: Any) -> dict | None:
    """Return {token, request_id, tool} for a Gateway invocation, else None."""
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
    token = next(
        (v for k, v in headers.items() if isinstance(k, str) and k.lower() == TOKEN_HEADER),
        "",
    )
    tool = custom.get("bedrockAgentCoreToolName")
    return {
        "token": token if isinstance(token, str) else "",
        "caller": None,
        "request_id": custom.get("bedrockAgentCoreAwsRequestId"),
        # Assigned by Lambda, not the caller. CloudTrail lists it in the
        # InvokeGateway record's downstreamRequestIds, so a direct invoke
        # can't produce a line that joins.
        "lambda_request_id": getattr(context, "aws_request_id", None),
        # Gateway tool names are "<target>___<tool>"; keep the tool part.
        "tool": tool.split("___")[-1] if isinstance(tool, str) else None,
    }


def audit(gw: dict, **fields: Any) -> None:
    """One JSON line per call: request ID, tool, caller, what was asked, decision."""
    line = {
        "audit": "ssc-07",
        "requestId": gw["request_id"],
        "lambdaRequestId": gw.get("lambda_request_id"),
        "tool": gw["tool"],
        "caller": gw["caller"],
        "sub": gw.get("sub"),
        "jti": gw.get("jti"),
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
    token = gw.pop("token")
    try:
        claims = verify(token)
    except InvalidMemberToken as exc:
        audit(gw, decision="bad_token", reason=str(exc))
        return None, result({"error": "Not authenticated"}, 401)
    gw.update(caller=claims[MEMBER_CLAIM].strip(), sub=claims["sub"], jti=claims.get("jti"))
    return gw, None
