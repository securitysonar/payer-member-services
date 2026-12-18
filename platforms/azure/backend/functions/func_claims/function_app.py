"""Azure Functions v2 entry point for ``func-claims``.

AuthLevel.ANONYMOUS is intentional (SSC-03: zero static function keys).
Platform-level Entra EasyAuth (``appRoleAssignmentRequired: true`` + ``Gateway.Invoke``
role assigned solely to APIM's Managed Identity) gates ingress before this code runs,
and ``shared.member_token.verify`` independently verifies the member's Entra OBO JWT.
"""

from __future__ import annotations

import azure.functions as func
from shared.gateway_identity import to_http_response

from func_claims.handlers import handle_get_claim, handle_list_claims

app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)


def _json_body(req: func.HttpRequest) -> dict:
    try:
        data = req.get_json()
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


@app.route(route="list_claims", methods=["POST", "GET"])
def list_claims(req: func.HttpRequest, context: func.Context) -> func.HttpResponse:
    return to_http_response(
        handle_list_claims(req.headers, invocation_id=context.invocation_id)
    )


@app.route(route="get_claim", methods=["POST"])
def get_claim(req: func.HttpRequest, context: func.Context) -> func.HttpResponse:
    return to_http_response(
        handle_get_claim(_json_body(req), req.headers, invocation_id=context.invocation_id)
    )
