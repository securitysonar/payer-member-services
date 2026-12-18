"""Tool guard, ported from an earlier customer scope guard's tests (Peter Campbell)."""

from types import SimpleNamespace

import pytest
from member_services.identity import ANONYMOUS, MemberIdentity
from member_services.tool_guard import (
    LOGIN_REQUIRED,
    MAX_REASON,
    REASON_REQUIRED,
    TOOL_NOT_PERMITTED,
    TOOLS,
    ToolGuard,
)

ALICE = MemberIdentity(member_id="M1001", sub="sub-M1001", id_token="ID.TOKEN")  # noqa: S106


def run(name, args=None, who=ALICE):
    event = SimpleNamespace(tool_use={"name": name, "input": args}, cancel_tool=False)
    ToolGuard(who).before_tool_call(event)
    return event


@pytest.mark.parametrize("tool", sorted(TOOLS))
def test_listed_tools_pass_for_a_member(tool):
    args = {"claimId": "CLM-0002", "reason": "Prior authorization was approved."}
    event = run(f"claims___{tool}", {k: v for k, v in args.items() if k in TOOLS[tool]})
    assert event.cancel_tool is False


@pytest.mark.parametrize("name", ["delete_claim", "claims___update_claim", "", "x___"])
def test_unlisted_tool_is_cancelled(name):
    assert run(name, {}).cancel_tool == TOOL_NOT_PERMITTED


@pytest.mark.parametrize("tool", sorted(TOOLS))
def test_anonymous_caller_is_cancelled(tool):
    assert run(f"t___{tool}", {}, who=ANONYMOUS).cancel_tool == LOGIN_REQUIRED


def test_model_supplied_member_id_is_dropped():
    event = run("claims___get_claim", {"claimId": "CLM-0101", "memberId": "M1002"})
    assert event.tool_use["input"] == {"claimId": "CLM-0101"}
    assert event.cancel_tool is False


def test_list_claims_takes_no_arguments():
    event = run("claims___list_claims", {"memberId": "M1002", "all": True})
    assert event.tool_use["input"] == {}


def test_non_dict_input_becomes_empty():
    event = run("benefits___get_benefits", "M1002")
    assert event.tool_use["input"] == {}


@pytest.mark.parametrize("reason", [None, "", "   ", "x" * (MAX_REASON + 1), 42])
def test_appeal_needs_a_reason(reason):
    event = run("appeals___submit_appeal", {"claimId": "CLM-0002", "reason": reason})
    assert event.cancel_tool == REASON_REQUIRED


def test_guard_registers_before_tool_call():
    from strands.hooks import BeforeToolCallEvent

    registered = []
    registry = SimpleNamespace(add_callback=lambda e, cb: registered.append(e))
    ToolGuard(ALICE).register_hooks(registry)
    assert registered == [BeforeToolCallEvent]
