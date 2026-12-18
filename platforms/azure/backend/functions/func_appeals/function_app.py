"""Azure Functions v2 entry point for ``func-appeals``.

AuthLevel.ANONYMOUS is intentional (SSC-03: zero static function keys).
Platform-level Entra EasyAuth (``appRoleAssignmentRequired: true`` + ``Gateway.Invoke``
role assigned solely to APIM's Managed Identity) gates ingress before this code runs,
and ``shared.member_token.verify`` independently verifies the member's Entra OBO JWT.
"""

from __future__ import annotations

import azure.functions as func
from shared.gateway_identity import to_http_response

from func_appeals.handlers import handle_submit_appeal

app = func.FunctionApp(http_auth_level=func.AuthLevel.ANONYMOUS)


def _json_body(req: func.HttpRequest) -> dict:
    try:
        data = req.get_json()
        return data if isinstance(data, dict) else {}
    except ValueError:
        return {}


@app.route(route="submit_appeal", methods=["POST"])
def submit_appeal(req: func.HttpRequest, context: func.Context) -> func.HttpResponse:
    return to_http_response(
        handle_submit_appeal(_json_body(req), req.headers, invocation_id=context.invocation_id)
    )
