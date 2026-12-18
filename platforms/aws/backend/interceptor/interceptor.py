"""Gateway REQUEST interceptor: hand the member's ID token to the tools (SSC-07).

The Gateway has verified the bearer token before this runs. The interceptor
copies it into ``x-member-token``, overwriting any value the caller sent, and
each target allowlists only that header. It forwards ID tokens only, because
access tokens don't carry ``custom:member_id``.

This function makes no access decision: the backend verifies the token again
itself. It decodes the token without verifying it, for its log line only, and
never logs the token.
"""

import base64
import json
from typing import Any

TOKEN_HEADER = "x-member-token"  # noqa: S105 (header name, not a secret)


def _bearer(headers: dict) -> str:
    auth = next(
        (v for k, v in headers.items() if isinstance(k, str) and k.lower() == "authorization"),
        "",
    )
    if not isinstance(auth, str) or not auth.lower().startswith("bearer "):
        return ""
    return auth.split(" ", 1)[1].strip()


def _unverified_claims(token: str) -> dict:
    try:
        segment = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
    except (IndexError, ValueError):
        return {}
    return claims if isinstance(claims, dict) else {}


def handler(event: Any, context: Any) -> dict:
    request = ((event or {}).get("mcp") or {}).get("gatewayRequest") or {}
    headers = request.get("headers") or {}
    token = _bearer(headers if isinstance(headers, dict) else {})
    claims = _unverified_claims(token)
    forwarded = token if claims.get("token_use") == "id" else ""
    body = request.get("body")
    params = body.get("params") if isinstance(body, dict) else None
    print(
        json.dumps(
            {
                "interceptor": "ssc-07",
                "method": body.get("method") if isinstance(body, dict) else None,
                "tool": params.get("name") if isinstance(params, dict) else None,
                "sub": claims.get("sub"),
                "jti": claims.get("jti"),
                "token_use": claims.get("token_use"),
                "forwarded": bool(forwarded),
            }
        )
    )
    return {
        "interceptorOutputVersion": "1.0",
        "mcp": {"transformedGatewayRequest": {"headers": {TOKEN_HEADER: forwarded}, "body": body}},
    }
