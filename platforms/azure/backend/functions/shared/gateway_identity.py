"""Request identity resolution, SSC-07 audit logging, and HTTP responses.

Every Function App receives two independent layers of authentication:
1. Platform ingress (EasyAuth) validates APIM's Managed Identity token carrying
   the ``Gateway.Invoke`` app role on ``api://az-payer-functions-backend``.
2. Application code (here) independently verifies the member's Entra OBO token
   in ``x-member-token`` via ``member_token.verify`` and extracts the member ID
   solely from the verified claim.

Every response echoes ``x-ms-invocation-id`` (the platform-assigned Azure
Functions ``InvocationId``) so APIM's immutable WORM ``ApiManagementGatewayLogs``
records the unforgeable backend invocation ID for the SSC-14 audit join.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from shared.member_token import (
    TOKEN_HEADER,
    InvalidMemberToken,
    extract_member_id,
    verify,
)

GATEWAY_REQUEST_ID_HEADER = "x-gateway-request-id"
INVOCATION_ID_HEADER = "x-ms-invocation-id"

AUDIT_LOGGER = logging.getLogger("ssc07.audit")
AUDIT_LOGGER.setLevel(logging.INFO)


@dataclass(frozen=True)
class ToolResponse:
    """Framework-neutral HTTP tool response convertible to func.HttpResponse."""

    status: int
    body: dict[str, Any]
    headers: dict[str, str]


def _get_header(headers: Mapping[str, str] | None, name: str) -> str:
    if not headers:
        return ""
    target = name.lower()
    for key, value in headers.items():
        if isinstance(key, str) and key.lower() == target:
            return value if isinstance(value, str) else ""
    return ""


def audit(gw: dict[str, Any], **fields: Any) -> None:
    """Emit one structured SSC-07 JSON audit line (never logging raw tokens)."""
    line = {
        "audit": "ssc-07",
        "gatewayRequestId": gw.get("gateway_request_id"),
        "invocationId": gw.get("invocation_id"),
        "tool": gw.get("tool"),
        "caller": gw.get("caller"),
        "oid": gw.get("oid"),
        "sub": gw.get("sub"),
        "uti": gw.get("uti"),
        **fields,
    }
    AUDIT_LOGGER.info(json.dumps(line, default=str))


def make_response(
    body: dict[str, Any],
    status: int = 200,
    *,
    invocation_id: str | None = None,
) -> ToolResponse:
    """Build a JSON response with error envelope and echoed ``x-ms-invocation-id``."""
    payload = {"statusCode": status, **body} if status >= 400 else dict(body)
    headers = {"Content-Type": "application/json"}
    if invocation_id:
        headers[INVOCATION_ID_HEADER] = invocation_id
    return ToolResponse(status=status, body=payload, headers=headers)


def resolve(
    headers: Mapping[str, str] | None,
    *,
    tool: str,
    invocation_id: str | None,
) -> tuple[dict[str, Any] | None, ToolResponse | None]:
    """Common entry checks. Returns ``(gw, None)`` to proceed or ``(None, response)`` to stop."""
    gateway_request_id = _get_header(headers, GATEWAY_REQUEST_ID_HEADER).strip()
    gw: dict[str, Any] = {
        "gateway_request_id": gateway_request_id or None,
        "invocation_id": invocation_id,
        "tool": tool,
        "caller": None,
        "oid": None,
        "sub": None,
        "uti": None,
    }

    if not gateway_request_id:
        audit(gw, decision="not_gateway")
        return None, make_response(
            {"error": "Not authorized"},
            403,
            invocation_id=invocation_id,
        )

    token = _get_header(headers, TOKEN_HEADER)
    try:
        claims = verify(token)
    except InvalidMemberToken as exc:
        audit(gw, decision="bad_token", reason=str(exc))
        return None, make_response(
            {"error": "Not authenticated"},
            401,
            invocation_id=invocation_id,
        )

    gw.update(
        caller=extract_member_id(claims),
        oid=claims["oid"].strip(),
        sub=claims["sub"].strip(),
        uti=claims.get("uti") or claims.get("jti"),
    )
    return gw, None


def to_http_response(resp: ToolResponse) -> Any:
    """Convert ``ToolResponse`` to ``azure.functions.HttpResponse`` at runtime."""
    import azure.functions as func

    return func.HttpResponse(
        body=json.dumps(resp.body, default=str),
        status_code=resp.status,
        headers=resp.headers,
        mimetype="application/json",
    )
