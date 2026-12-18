"""Azure Functions v2 entry point for ``func-benefits``.

AuthLevel.ANONYMOUS is intentional (SSC-03: zero static function keys).
Platform-level Entra EasyAuth (``appRoleAssignmentRequired: true`` + ``Gateway.Invoke``
role assigned solely to APIM's Managed Identity) gates ingress before this code runs,
and ``shared.member_token.verify`` independently verifies the member's Entra OBO JWT.
"""

from __future__ import annotations

import azure.functions as func
from shared.gateway_identity import to_http_response

from func_benefits.handlers import handle_get_benefits

app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)


@app.route(route="get_benefits", methods=["POST", "GET"])
def get_benefits(req: func.HttpRequest, context: func.Context) -> func.HttpResponse:
    return to_http_response(
        handle_get_benefits(req.headers, invocation_id=context.invocation_id)
    )
