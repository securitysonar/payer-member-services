"""Deterministic ToolGuard: default-deny tool allowlist & argument sanitization (SSC-04, SSC-05).

Matches the AWS Bedrock AgentCore Strands ``ToolGuard`` contract:
- Every tool must be listed in ``TOOLS``. Unlisted or model-invented names are blocked.
- No tool executes for an anonymous caller.
- Only declared arguments reach a tool; undeclared keys (such as ``memberId`` or
  ``userId``) are dropped and logged so identity never comes from the model.
- ``submit_appeal`` requires a non-empty reason of 1-1000 characters.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from az_member_services.identity import MemberIdentity

logger = logging.getLogger(__name__)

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


@dataclass(frozen=True)
class GuardDecision:
    allowed: bool
    sanitized_args: dict[str, Any]
    reason: str = ""


class ToolGuard:
    """Deterministic pre-tool-call guard bound to one verified ``MemberIdentity``."""

    def __init__(self, identity: MemberIdentity) -> None:
        self._identity = identity

    def check(self, tool_name: str, arguments: Any) -> GuardDecision:
        name = str(tool_name or "")
        canonical = base_name(name)
        allowed_keys = TOOLS.get(canonical)
        if allowed_keys is None:
            logger.error("blocked %s: not in TOOLS", name)
            return GuardDecision(allowed=False, sanitized_args={}, reason=TOOL_NOT_PERMITTED)
        if not self._identity.is_authenticated:
            logger.warning("blocked %s: anonymous caller", name)
            return GuardDecision(allowed=False, sanitized_args={}, reason=LOGIN_REQUIRED)

        args = arguments if isinstance(arguments, dict) else {}
        dropped = sorted(set(args) - allowed_keys)
        if dropped:
            logger.warning("%s: dropped undeclared arguments %s", name, dropped)
        sanitized = {k: v for k, v in args.items() if k in allowed_keys}

        if canonical == "submit_appeal":
            reason = sanitized.get("reason")
            if not isinstance(reason, str) or not 1 <= len(reason.strip()) <= MAX_REASON:
                return GuardDecision(allowed=False, sanitized_args={}, reason=REASON_REQUIRED)

        return GuardDecision(allowed=True, sanitized_args=sanitized)
