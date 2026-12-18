"""Benefits handler: get_benefits, strictly for the calling member's own plan."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from shared.cosmos import get_container, read_item_or_none
from shared.gateway_identity import ToolResponse, audit, make_response, resolve


def _members_container(container: Any | None = None) -> Any:
    return container if container is not None else get_container("MEMBERS_CONTAINER", "Members")


def _plans_container(container: Any | None = None) -> Any:
    return container if container is not None else get_container("PLANS_CONTAINER", "Plans")


def handle_get_benefits(
    headers: Mapping[str, str] | None,
    *,
    invocation_id: str | None,
    members_container: Any | None = None,
    plans_container: Any | None = None,
) -> ToolResponse:
    gw, stop = resolve(headers, tool="get_benefits", invocation_id=invocation_id)
    if stop:
        return stop

    caller = gw["caller"]
    member = read_item_or_none(_members_container(members_container), caller, caller)
    if not member:
        audit(gw, decision="not_found")
        return make_response({"error": "Member not found"}, 404, invocation_id=invocation_id)

    plan_id = member["planId"]
    plan = read_item_or_none(_plans_container(plans_container), plan_id, plan_id)
    if not plan:
        audit(gw, decision="not_found", planId=plan_id)
        return make_response({"error": "Plan not found"}, 404, invocation_id=invocation_id)

    audit(gw, decision="allow", planId=plan_id)
    return make_response({"plan": plan}, invocation_id=invocation_id)
