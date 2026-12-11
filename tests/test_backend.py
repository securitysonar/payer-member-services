"""SSC-07 backend checks: each member reaches only their own records."""

import importlib
import json
import os
from types import SimpleNamespace

import jwt
import pytest
from conftest import OTHER_KEY, make_token

SEED = os.path.join(os.path.dirname(__file__), "..", "backend", "seed")


def seed(name):
    with open(os.path.join(SEED, f"{name}.json")) as f:
        return json.load(f)


class FakeTable:
    def __init__(self, keys, items=()):
        self.keys = keys
        self.items = {tuple(i[k] for k in keys): dict(i) for i in items}
        self.puts = []

    def get_item(self, Key):
        item = self.items.get(tuple(Key[k] for k in self.keys))
        return {"Item": item} if item else {}

    def query(self, KeyConditionExpression):
        member = KeyConditionExpression.get_expression()["values"][1]
        return {"Items": [i for i in self.items.values() if i["memberId"] == member]}

    def put_item(self, Item, ConditionExpression=None):
        self.puts.append(Item)
        self.items[tuple(Item[k] for k in self.keys)] = Item


def ctx(caller=None, tool="get_claim", headers_as_string=False, gateway=True, token=None):
    """Gateway client context. `caller` is a member to mint a valid token for."""
    if not gateway:
        return SimpleNamespace(client_context=None, aws_request_id="direct-1")
    if token is None and caller is not None:
        token = make_token(caller)
    headers = {} if token is None else {"X-Member-Token": token}
    custom = {
        "bedrockAgentCoreToolName": f"member-services___{tool}",
        "bedrockAgentCoreAwsRequestId": "gw-req-1",
        "bedrockAgentCorePropagatedHeaders": json.dumps(headers) if headers_as_string else headers,
    }
    return SimpleNamespace(
        client_context=SimpleNamespace(custom=custom), aws_request_id="lambda-req-1"
    )


@pytest.fixture
def tables(monkeypatch):
    t = {
        "claims": FakeTable(("memberId", "claimId"), seed("claims")),
        "members": FakeTable(("memberId",), seed("members")),
        "plans": FakeTable(("planId",), seed("plans")),
        "appeals": FakeTable(("memberId", "appealId")),
    }
    claims = importlib.import_module("claims")
    benefits = importlib.import_module("benefits")
    appeals = importlib.import_module("appeals")
    monkeypatch.setattr(claims, "claims_table", t["claims"])
    monkeypatch.setattr(benefits, "members_table", t["members"])
    monkeypatch.setattr(benefits, "plans_table", t["plans"])
    monkeypatch.setattr(appeals, "claims_table", t["claims"])
    monkeypatch.setattr(appeals, "appeals_table", t["appeals"])
    return SimpleNamespace(claims=claims, benefits=benefits, appeals=appeals, t=t)


def audits(capsys):
    return [json.loads(line) for line in capsys.readouterr().out.splitlines() if line]


# --- claims ---------------------------------------------------------------


def test_member_reads_own_claim(tables, capsys):
    r = tables.claims.handler({"claimId": "CLM-0001"}, ctx("M1001"))
    assert r["claim"]["claimId"] == "CLM-0001"
    line = audits(capsys)[-1]
    assert line["requestId"] == "gw-req-1"
    assert line["lambdaRequestId"] == "lambda-req-1"
    assert (line["tool"], line["caller"], line["sub"]) == ("get_claim", "M1001", "sub-M1001")
    assert (line["decision"], line["claimId"]) == ("allow", "CLM-0001")
    assert line["jti"]


@pytest.mark.parametrize(("caller", "other"), [("M1001", "CLM-0101"), ("M1002", "CLM-0001")])
def test_other_members_claim_is_not_found(tables, capsys, caller, other):
    r = tables.claims.handler({"claimId": other}, ctx(caller))
    assert r == {"statusCode": 404, "error": "Claim not found"}
    assert audits(capsys)[-1]["decision"] == "not_found"


def test_list_returns_only_own_claims(tables, capsys):
    r = tables.claims.handler({}, ctx("M1001", tool="list_claims"))
    assert {c["claimId"] for c in r["claims"]} == {"CLM-0001", "CLM-0002", "CLM-0003"}
    assert audits(capsys)[-1]["count"] == 3


def test_list_ignores_member_id_in_arguments(tables):
    r = tables.claims.handler({"memberId": "M1002"}, ctx("M1001", tool="list_claims"))
    assert all(c["claimId"].startswith("CLM-000") for c in r["claims"])


def test_headers_as_json_string(tables):
    r = tables.claims.handler({"claimId": "CLM-0001"}, ctx("M1001", headers_as_string=True))
    assert r["claim"]["memberId"] == "M1001"


# --- benefits -------------------------------------------------------------


def test_benefits_come_from_callers_plan(tables):
    a = tables.benefits.handler({}, ctx("M1001", tool="get_benefits"))
    c = tables.benefits.handler({"planId": "PLN-GOLD-PPO"}, ctx("M1003", tool="get_benefits"))
    assert a["plan"]["planId"] == "PLN-GOLD-PPO"
    assert c["plan"]["planId"] == "PLN-BRONZE-HMO"


def test_unknown_member_gets_no_benefits(tables):
    r = tables.benefits.handler({}, ctx("M9999", tool="get_benefits"))
    assert r["statusCode"] == 404


# --- appeals --------------------------------------------------------------


def test_appeal_on_own_claim_is_written(tables, capsys):
    r = tables.appeals.handler(
        {"claimId": "CLM-0002", "reason": "Prior authorization was approved."},
        ctx("M1001", tool="submit_appeal"),
    )
    assert r["appeal"]["memberId"] == "M1001"
    assert r["appeal"]["gatewayRequestId"] == "gw-req-1"
    assert len(tables.t["appeals"].puts) == 1
    assert audits(capsys)[-1]["decision"] == "allow"


def test_appeal_on_other_members_claim_writes_nothing(tables, capsys):
    r = tables.appeals.handler(
        {"claimId": "CLM-0102", "reason": "x"}, ctx("M1001", tool="submit_appeal")
    )
    assert r == {"statusCode": 404, "error": "Claim not found"}
    assert tables.t["appeals"].puts == []
    assert audits(capsys)[-1]["decision"] == "not_found"


@pytest.mark.parametrize(
    "event",
    [{}, {"claimId": "CLM-0002"}, {"claimId": "CLM-0002", "reason": "x" * 1001}],
)
def test_appeal_requires_claim_and_reason(tables, event):
    r = tables.appeals.handler(event, ctx("M1001", tool="submit_appeal"))
    assert r["statusCode"] == 400
    assert tables.t["appeals"].puts == []


# --- entry checks, every function ----------------------------------------

HANDLERS = [("claims", "get_claim"), ("benefits", "get_benefits"), ("appeals", "submit_appeal")]


@pytest.mark.parametrize(("module", "tool"), HANDLERS)
def test_non_gateway_call_is_refused(tables, capsys, module, tool):
    r = getattr(tables, module).handler({"claimId": "CLM-0001"}, ctx(gateway=False))
    assert r == {"statusCode": 403, "error": "Not authorized"}
    assert audits(capsys)[-1]["decision"] == "not_gateway"


BAD_TOKENS = {
    "missing": None,
    "empty": "",
    "not_a_jwt": "not.a.jwt",
    "wrong_key": make_token(key=OTHER_KEY),
    "unknown_kid": make_token(kid="attacker-key"),
    "hs256": make_token(key="shared-secret-shared-secret-shared", alg="HS256"),
    "expired": make_token(exp=1, iat=0),
    "wrong_issuer": make_token(iss="https://cognito-idp.us-east-2.amazonaws.com/us-east-2_Other"),
    "wrong_audience": make_token(aud="another-client"),
    "access_token": make_token(token_use="access"),
    "no_member_claim": make_token(drop=("custom:member_id",)),
    "blank_member_claim": make_token(member="  "),
    "no_exp": make_token(drop=("exp",)),
}


@pytest.mark.parametrize(("module", "tool"), HANDLERS)
@pytest.mark.parametrize("case", sorted(BAD_TOKENS))
def test_bad_token_is_refused(tables, capsys, module, tool, case):
    r = getattr(tables, module).handler(
        {"claimId": "CLM-0001", "reason": "x"}, ctx(token=BAD_TOKENS[case], tool=tool)
    )
    assert r == {"statusCode": 401, "error": "Not authenticated"}
    assert audits(capsys)[-1]["decision"] == "bad_token"
    assert tables.t["appeals"].puts == []


def test_unsigned_token_is_refused(tables):
    unsigned = jwt.encode({"custom:member_id": "M1002", "token_use": "id"}, None, algorithm="none")
    r = tables.claims.handler({"claimId": "CLM-0101"}, ctx(token=unsigned))
    assert r["statusCode"] == 401


# --- forged direct invocation (the M1 weakness) ---------------------------


def test_forged_client_context_with_member_header_gets_nothing(tables):
    """A direct invoke that fakes Gateway metadata and names another member."""
    forged = SimpleNamespace(
        client_context=SimpleNamespace(
            custom={
                "bedrockAgentCoreToolName": "claims___get_claim",
                "bedrockAgentCoreAwsRequestId": "forged",
                "bedrockAgentCorePropagatedHeaders": {"x-member-id": "M1002"},
            }
        )
    )
    r = tables.claims.handler({"claimId": "CLM-0101"}, forged)
    assert r["statusCode"] == 401


def test_forged_client_context_with_own_token_reaches_only_own_data(tables):
    """M1001 holds a valid token and invokes directly, asking for M1002's claim."""
    r = tables.claims.handler({"claimId": "CLM-0101", "memberId": "M1002"}, ctx("M1001"))
    assert r == {"statusCode": 404, "error": "Claim not found"}


def test_token_is_never_logged(tables, capsys):
    token = make_token("M1001")
    tables.claims.handler({"claimId": "CLM-0001"}, ctx(token=token))
    tables.claims.handler({}, ctx(token=make_token(key=OTHER_KEY)))
    out = capsys.readouterr().out
    assert token not in out
    assert token.split(".")[2] not in out


@pytest.mark.parametrize(("module", "tool"), HANDLERS)
def test_tool_not_served_by_function_is_refused(tables, module, tool):
    r = getattr(tables, module).handler({}, ctx("M1001", tool="delete_everything"))
    assert r["statusCode"] == 400
