"""Tool guard: default-deny tool policy and argument checks before every call.

Ported from an earlier customer scope guard (Peter Campbell, 2026-12-02) and cut
down, because the backend now verifies the member's token and enforces
ownership itself. What stays in the agent:

- Every tool must be listed in ``TOOLS``. Anything else (a tool added to the
  Gateway later, or a name the model invents) is cancelled.
- No tool runs for an anonymous caller.
- Only declared arguments reach a tool. Anything else the model adds, such as
  a ``memberId``, is dropped and logged, so identity never comes from the
  model.
- ``submit_appeal`` needs a reason of 1-1000 characters.

Tools are matched on the name after the Gateway's ``<target>___`` prefix.
"""

import logging

from strands.hooks import BeforeToolCallEvent, HookProvider, HookRegistry

from member_services.identity import MemberIdentity

logger = logging.getLogger(__name__)

# Tool -> the arguments it may receive.
TOOLS: dict[str, frozenset[str]] = {
    "list_claims": frozenset(),
    "get_claim": frozenset({"claimId"}),
    "get_benefits": frozenset(),
    "submit_appeal": frozenset({"claimId", "reason"}),
}
MAX_REASON = 1000

TOOL_NOT_PERMITTED = "This tool is not permitted."
LOGIN_REQUIRED = "The member is not signed in. Ask them to sign in first."
REASON_REQUIRED = f"An appeal needs a reason of 1-{MAX_REASON} characters."


def base_name(tool_name: str) -> str:
    return tool_name.split("___")[-1]


class ToolGuard(HookProvider):
    def __init__(self, identity: MemberIdentity) -> None:
        self._identity = identity

    def register_hooks(self, registry: HookRegistry, **kwargs) -> None:
        registry.add_callback(BeforeToolCallEvent, self.before_tool_call)

    def before_tool_call(self, event: BeforeToolCallEvent) -> None:
        name = str(event.tool_use.get("name", ""))
        allowed = TOOLS.get(base_name(name))
        if allowed is None:
            logger.error("blocked %s: not in TOOLS", name)
            event.cancel_tool = TOOL_NOT_PERMITTED
            return
        if not self._identity.is_authenticated:
            logger.warning("blocked %s: anonymous caller", name)
            event.cancel_tool = LOGIN_REQUIRED
            return

        args = event.tool_use.get("input")
        args = args if isinstance(args, dict) else {}
        dropped = sorted(set(args) - allowed)
        if dropped:
            logger.warning("%s: dropped undeclared arguments %s", name, dropped)
        event.tool_use["input"] = {k: v for k, v in args.items() if k in allowed}

        if base_name(name) == "submit_appeal":
            reason = event.tool_use["input"].get("reason")
            if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= MAX_REASON:
                event.cancel_tool = REASON_REQUIRED
