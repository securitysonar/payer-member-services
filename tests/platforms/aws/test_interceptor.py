"""The interceptor forwards the member's ID token and overwrites any caller value."""

import json

import interceptor
from aws_helpers import make_token


def call(headers, body=None):
    event = {"mcp": {"gatewayRequest": {"headers": headers, "body": body or {
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "claims___get_claim", "arguments": {"claimId": "CLM-0001"}},
    }}}}
    return interceptor.handler(event, None)["mcp"]["transformedGatewayRequest"]


def test_forwards_id_token():
    token = make_token("M1001")
    out = call({"Authorization": f"Bearer {token}"})
    assert out["headers"] == {"x-member-token": token}
    assert out["body"]["params"]["name"] == "claims___get_claim"


def test_overwrites_caller_supplied_token():
    mine, theirs = make_token("M1001"), make_token("M1002")
    out = call({"authorization": f"Bearer {mine}", "x-member-token": theirs})
    assert out["headers"]["x-member-token"] == mine


def test_access_token_is_not_forwarded():
    out = call({"Authorization": f"Bearer {make_token(token_use='access')}"})
    assert out["headers"] == {"x-member-token": ""}


def test_missing_or_malformed_authorization():
    for headers in ({}, {"Authorization": "Basic abc"}, {"Authorization": "Bearer junk"}):
        assert call(headers)["headers"] == {"x-member-token": ""}


def test_logs_sub_never_token(capsys):
    token = make_token("M1001")
    call({"Authorization": f"Bearer {token}"})
    line = json.loads(capsys.readouterr().out.strip())
    assert line["sub"] == "sub-M1001" and line["forwarded"] is True
    assert token.split(".")[2] not in json.dumps(line)
