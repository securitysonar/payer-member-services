"""Unit tests for deterministic ToolGuard allowlist & argument sanitization."""

from __future__ import annotations

import logging

import pytest
from az_member_services.identity import ANONYMOUS, MemberIdentity
from az_member_services.tool_guard import (
    LOGIN_REQUIRED,
    REASON_REQUIRED,
    TOOL_NOT_PERMITTED,
    ToolGuard,
)

SIGNED_IN = MemberIdentity(
    member_id="M1001",
    oid="oid-M1001",
    sub="sub-M1001",
    uti="uti-1",
    member_token="jwt-token",
)


def test_allowed_tools_pass_and_drop_undeclared_arguments(caplog: pytest.LogCaptureFixture):
    caplog.set_level(logging.WARNING)
    guard = ToolGuard(SIGNED_IN)

    d1 = guard.check("list_claims", {"memberId": "M1002", "userId": "evil"})
    assert d1.allowed is True
    assert d1.sanitized_args == {}
    assert "dropped undeclared arguments" in caplog.text

    d2 = guard.check("claims___get_claim", {"claimId": "CLM-0001", "memberId": "M1002"})
    assert d2.allowed is True
    assert d2.sanitized_args == {"claimId": "CLM-0001"}

    d3 = guard.check("get_benefits", {"planId": "PLN-GOLD-PPO"})
    assert d3.allowed is True
    assert d3.sanitized_args == {}

    d4 = guard.check(
        "submit_appeal",
        {"claimId": "CLM-0002", "reason": "Approved prior auth", "memberId": "M1002"},
    )
    assert d4.allowed is True
    assert d4.sanitized_args == {"claimId": "CLM-0002", "reason": "Approved prior auth"}


@pytest.mark.parametrize("tool_name", ["delete_claims", "admin_dump", "", "claims___unknown"])
def test_unlisted_tools_are_blocked(tool_name: str):
    guard = ToolGuard(SIGNED_IN)
    decision = guard.check(tool_name, {})
    assert decision.allowed is False
    assert decision.reason == TOOL_NOT_PERMITTED


def test_anonymous_caller_is_blocked():
    guard = ToolGuard(ANONYMOUS)
    decision = guard.check("list_claims", {})
    assert decision.allowed is False
    assert decision.reason == LOGIN_REQUIRED


@pytest.mark.parametrize("reason", [None, "", "   ", "x" * 1001])
def test_submit_appeal_requires_valid_reason(reason: object):
    guard = ToolGuard(SIGNED_IN)
    decision = guard.check("submit_appeal", {"claimId": "CLM-0002", "reason": reason})
    assert decision.allowed is False
    assert decision.reason == REASON_REQUIRED
