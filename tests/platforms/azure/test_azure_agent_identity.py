"""Unit tests for Hosted Agent inbound JWT verification and secretless OBO (SSC-03, SSC-07)."""

from __future__ import annotations

import jwt
import pytest
from az_member_services import config, identity, obo
from azure_helpers import MEMBER_CLAIM, OTHER_KEY, TENANT_ID, make_agent_token, make_token

AGENT_CFG = config.Config(
    issuer=f"https://login.microsoftonline.com/{TENANT_ID}/v2.0",
    agent_audience="api://az-payer-agent",
    agent_scope="Member.Access",
    member_id_claim=MEMBER_CLAIM,
    agent_client_id="22222222-2222-2222-2222-222222222222",
    tools_scope="api://az-payer-tools/Tools.Invoke",
    gateway_url="https://apim-test.azure-api.net/mcp/member-services",
    foundry_endpoint="https://foundry-test.cognitiveservices.azure.com/",
    model_deployment="gpt-4.1",
)


def test_valid_x_client_member_token_authenticates():
    tok = make_agent_token("M1001")
    ident = identity.from_headers({"X-Client-Member-Token": tok}, AGENT_CFG)
    assert ident.is_authenticated
    assert ident.member_id == "M1001"
    assert ident.oid == "oid-M1001"
    assert ident.sub == "sub-M1001"
    assert ident.uti
    assert tok not in repr(ident)


def test_bearer_prefix_in_x_client_header_accepted():
    tok = make_agent_token("M1002")
    ident = identity.from_headers({"x-client-member-token": f"Bearer {tok}"}, AGENT_CFG)
    assert ident.is_authenticated
    assert ident.member_id == "M1002"


def test_authorization_header_alone_is_ignored():
    tok = make_agent_token("M1001")
    ident = identity.from_headers({"Authorization": f"Bearer {tok}"}, AGENT_CFG)
    assert ident is identity.ANONYMOUS


BAD_AGENT_TOKENS = {
    "missing": None,
    "empty": "",
    "not_jwt": "abc.def",
    "wrong_key": make_agent_token(key=OTHER_KEY),
    "unknown_kid": make_agent_token(kid="evil-kid"),
    "hs256": make_agent_token(key="shared-secret-shared-secret-shared", alg="HS256"),
    "expired": make_agent_token(exp=1, iat=0),
    "wrong_issuer": make_agent_token(iss="https://login.microsoftonline.com/other/v2.0"),
    "tools_audience_rejected": make_token("M1001"),
    "wrong_scope": make_agent_token(scp="Tools.Invoke"),
    "substring_scope": make_agent_token(scp="Member.AccessAll"),
    "missing_oid": make_agent_token(drop=("oid",)),
    "missing_member_claim": make_agent_token(drop=(MEMBER_CLAIM,)),
    "blank_member_claim": make_agent_token(member="  "),
    "unsigned": jwt.encode({MEMBER_CLAIM: "M1001", "scp": "Member.Access"}, None, algorithm="none"),
}


@pytest.mark.parametrize("case", sorted(BAD_AGENT_TOKENS))
def test_bad_tokens_fail_closed_to_anonymous(case: str):
    tok = BAD_AGENT_TOKENS[case]
    headers = {} if tok is None else {"x-client-member-token": tok}
    assert identity.from_headers(headers, AGENT_CFG) is identity.ANONYMOUS


def test_obo_exchange_uses_federated_assertion_without_secrets():
    tok = make_agent_token("M1001")
    ident = identity.from_headers({"x-client-member-token": tok}, AGENT_CFG)
    captured: dict[str, object] = {}

    class FakeCca:
        def __init__(self, *, client_id: str, authority: str, client_credential: dict[str, str]):
            captured["client_id"] = client_id
            captured["authority"] = authority
            captured["client_credential"] = client_credential

        def acquire_token_on_behalf_of(self, *, user_assertion: str, scopes: list[str]):
            captured["user_assertion"] = user_assertion
            captured["scopes"] = scopes
            return {"access_token": "obo-tools-jwt"}

    exchanged = obo.exchange_for_tools_token(
        ident,
        AGENT_CFG,
        assertion_provider=lambda: "uami-fic-assertion",
        app_factory=FakeCca,
    )
    assert exchanged == "obo-tools-jwt"
    assert captured["client_id"] == AGENT_CFG.agent_client_id
    assert captured["authority"] == f"https://login.microsoftonline.com/{TENANT_ID}"
    assert captured["client_credential"] == {"client_assertion": "uami-fic-assertion"}
    assert captured["user_assertion"] == tok
    assert captured["scopes"] == ["api://az-payer-tools/Tools.Invoke"]


def test_obo_exchange_rejects_anonymous_and_hides_tokens_on_error():
    with pytest.raises(obo.OboExchangeError):
        obo.exchange_for_tools_token(identity.ANONYMOUS, AGENT_CFG)

    tok = make_agent_token("M1001")
    ident = identity.from_headers({"x-client-member-token": tok}, AGENT_CFG)

    class FailingCca:
        def __init__(self, **_: object):
            pass

        def acquire_token_on_behalf_of(self, **_: object):
            return {"error": "invalid_grant", "error_description": f"secret {tok}"}

    with pytest.raises(obo.OboExchangeError) as exc_info:
        obo.exchange_for_tools_token(
            ident,
            AGENT_CFG,
            assertion_provider=lambda: "fic",
            app_factory=FailingCca,
        )
    assert tok not in str(exc_info.value)
