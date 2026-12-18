"""SSC-07 backend unit tests: every member reaches only their own records."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import jwt
import pytest
from azure.cosmos.exceptions import CosmosResourceExistsError, CosmosResourceNotFoundError
from azure_helpers import MEMBER_CLAIM, OTHER_KEY, make_token
from func_appeals.handlers import handle_submit_appeal
from func_benefits.handlers import handle_get_benefits
from func_claims.handlers import handle_get_claim, handle_list_claims
from shared import member_token
from shared.gateway_identity import INVOCATION_ID_HEADER

SEED_DIR = Path(__file__).resolve().parents[3] / "core" / "neptune_core" / "seed"


def load_seed(name: str) -> list[dict[str, Any]]:
    return json.loads((SEED_DIR / f"{name}.json").read_text(encoding="utf-8"))


class FakeCosmosContainer:
    """In-memory Cosmos DB container enforcing strict partition-key isolation."""

    def __init__(self, pk_field: str, id_field: str, items: list[dict[str, Any]] = ()) -> None:
        self.pk_field = pk_field
        self.id_field = id_field
        self.items: dict[tuple[str, str], dict[str, Any]] = {}
        self.created: list[dict[str, Any]] = []
        for raw in items:
            doc = self._with_meta(raw)
            self.items[(doc[pk_field], doc["id"])] = doc

    def _with_meta(self, raw: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": raw.get("id", raw[self.id_field]),
            **raw,
            "_rid": "fake-rid",
            "_self": "dbs/fake/colls/fake/docs/fake",
            "_etag": '"00000000-0000-0000-0000-000000000000"',
            "_ts": 1700000000,
        }

    def read_item(self, item: str, partition_key: str) -> dict[str, Any]:
        doc = self.items.get((partition_key, item))
        if doc is None:
            raise CosmosResourceNotFoundError(status_code=404, message="Not found")
        return dict(doc)

    def query_items(
        self,
        query: str,
        parameters: list[dict[str, Any]],
        partition_key: str,
    ) -> list[dict[str, Any]]:
        assert partition_key is not None, "Cross-partition queries are forbidden"
        return [
            dict(doc)
            for (pk, _), doc in self.items.items()
            if pk == partition_key
        ]

    def create_item(self, body: dict[str, Any]) -> dict[str, Any]:
        key = (body[self.pk_field], body["id"])
        if key in self.items:
            raise CosmosResourceExistsError(status_code=409, message="Already exists")
        doc = self._with_meta(body)
        self.items[key] = doc
        self.created.append(body)
        return dict(doc)


def gw_headers(
    caller: str | None = None,
    *,
    gateway: bool = True,
    token: str | None = None,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    headers: dict[str, str] = {}
    if gateway:
        headers["x-gateway-request-id"] = "apim-req-1"
    if token is None and caller is not None:
        token = make_token(caller)
    if token is not None:
        headers["X-Member-Token"] = token
    if extra:
        headers.update(extra)
    return headers


@pytest.fixture
def containers() -> SimpleNamespace:
    return SimpleNamespace(
        claims=FakeCosmosContainer("memberId", "claimId", load_seed("claims")),
        members=FakeCosmosContainer("memberId", "memberId", load_seed("members")),
        plans=FakeCosmosContainer("planId", "planId", load_seed("plans")),
        appeals=FakeCosmosContainer("memberId", "appealId"),
    )


def audit_lines(caplog: pytest.LogCaptureFixture) -> list[dict[str, Any]]:
    return [
        json.loads(record.getMessage())
        for record in caplog.records
        if record.name == "ssc07.audit"
    ]


# --- claims ---------------------------------------------------------------


def test_member_reads_own_claim(containers: SimpleNamespace, caplog: pytest.LogCaptureFixture):
    caplog.set_level(logging.INFO, logger="ssc07.audit")
    resp = handle_get_claim(
        {"claimId": "CLM-0001"},
        gw_headers("M1001"),
        invocation_id="inv-claims-1",
        container=containers.claims,
    )
    assert resp.status == 200
    assert resp.headers[INVOCATION_ID_HEADER] == "inv-claims-1"
    claim = resp.body["claim"]
    assert claim["claimId"] == "CLM-0001"
    assert "id" not in claim
    assert not any(k.startswith("_") for k in claim)

    line = audit_lines(caplog)[-1]
    assert line["audit"] == "ssc-07"
    assert line["gatewayRequestId"] == "apim-req-1"
    assert line["invocationId"] == "inv-claims-1"
    assert (line["tool"], line["caller"], line["oid"], line["sub"]) == (
        "get_claim",
        "M1001",
        "oid-M1001",
        "sub-M1001",
    )
    assert (line["decision"], line["claimId"]) == ("allow", "CLM-0001")
    assert line["uti"]


@pytest.mark.parametrize(("caller", "other"), [("M1001", "CLM-0101"), ("M1002", "CLM-0001")])
def test_other_members_claim_is_not_found(
    containers: SimpleNamespace,
    caplog: pytest.LogCaptureFixture,
    caller: str,
    other: str,
):
    caplog.set_level(logging.INFO, logger="ssc07.audit")
    resp = handle_get_claim(
        {"claimId": other},
        gw_headers(caller),
        invocation_id="inv-claims-2",
        container=containers.claims,
    )
    assert resp.status == 404
    assert resp.body == {"statusCode": 404, "error": "Claim not found"}
    assert resp.headers[INVOCATION_ID_HEADER] == "inv-claims-2"
    assert audit_lines(caplog)[-1]["decision"] == "not_found"


def test_list_returns_only_own_claims_sorted_desc(
    containers: SimpleNamespace,
    caplog: pytest.LogCaptureFixture,
):
    caplog.set_level(logging.INFO, logger="ssc07.audit")
    resp = handle_list_claims(
        gw_headers("M1001"),
        invocation_id="inv-list-1",
        container=containers.claims,
    )
    assert resp.status == 200
    ids = [c["claimId"] for c in resp.body["claims"]]
    assert ids == ["CLM-0003", "CLM-0002", "CLM-0001"]
    assert audit_lines(caplog)[-1]["count"] == 3


def test_get_claim_requires_claim_id(containers: SimpleNamespace):
    resp = handle_get_claim(
        {"claimId": "   "},
        gw_headers("M1001"),
        invocation_id="inv-bad-1",
        container=containers.claims,
    )
    assert resp.status == 400
    assert resp.body == {"statusCode": 400, "error": "claimId is required"}


# --- benefits -------------------------------------------------------------


def test_benefits_come_from_callers_plan(containers: SimpleNamespace):
    resp_a = handle_get_benefits(
        gw_headers("M1001"),
        invocation_id="inv-ben-1",
        members_container=containers.members,
        plans_container=containers.plans,
    )
    resp_c = handle_get_benefits(
        gw_headers("M1003"),
        invocation_id="inv-ben-2",
        members_container=containers.members,
        plans_container=containers.plans,
    )
    assert resp_a.status == 200
    assert resp_a.body["plan"]["planId"] == "PLN-GOLD-PPO"
    assert resp_c.status == 200
    assert resp_c.body["plan"]["planId"] == "PLN-BRONZE-HMO"


def test_unknown_member_gets_no_benefits(containers: SimpleNamespace):
    resp = handle_get_benefits(
        gw_headers("M9999"),
        invocation_id="inv-ben-3",
        members_container=containers.members,
        plans_container=containers.plans,
    )
    assert resp.status == 404
    assert resp.body == {"statusCode": 404, "error": "Member not found"}


# --- appeals --------------------------------------------------------------


def test_appeal_on_own_claim_is_written_append_only(
    containers: SimpleNamespace,
    caplog: pytest.LogCaptureFixture,
):
    caplog.set_level(logging.INFO, logger="ssc07.audit")
    resp = handle_submit_appeal(
        {"claimId": "CLM-0002", "reason": "Prior authorization was approved."},
        gw_headers("M1001"),
        invocation_id="inv-apl-1",
        claims_container=containers.claims,
        appeals_container=containers.appeals,
    )
    assert resp.status == 200
    appeal = resp.body["appeal"]
    assert appeal["memberId"] == "M1001"
    assert appeal["claimId"] == "CLM-0002"
    assert appeal["status"] == "RECEIVED"
    assert appeal["gatewayRequestId"] == "apim-req-1"
    assert len(containers.appeals.created) == 1
    assert containers.appeals.created[0]["id"] == appeal["appealId"]
    assert audit_lines(caplog)[-1]["decision"] == "allow"


def test_appeal_on_other_members_claim_writes_nothing(
    containers: SimpleNamespace,
    caplog: pytest.LogCaptureFixture,
):
    caplog.set_level(logging.INFO, logger="ssc07.audit")
    resp = handle_submit_appeal(
        {"claimId": "CLM-0102", "reason": "Unauthorized attempt"},
        gw_headers("M1001"),
        invocation_id="inv-apl-2",
        claims_container=containers.claims,
        appeals_container=containers.appeals,
    )
    assert resp.status == 404
    assert resp.body == {"statusCode": 404, "error": "Claim not found"}
    assert containers.appeals.created == []
    assert audit_lines(caplog)[-1]["decision"] == "not_found"


@pytest.mark.parametrize(
    "payload",
    [{}, {"claimId": "CLM-0002"}, {"claimId": "CLM-0002", "reason": "x" * 1001}],
)
def test_appeal_requires_claim_and_valid_reason(
    containers: SimpleNamespace,
    payload: dict[str, Any],
):
    resp = handle_submit_appeal(
        payload,
        gw_headers("M1001"),
        invocation_id="inv-apl-3",
        claims_container=containers.claims,
        appeals_container=containers.appeals,
    )
    assert resp.status == 400
    assert containers.appeals.created == []


# --- entry checks across all handlers -------------------------------------


def _invoke(tool: str, containers: SimpleNamespace, headers: dict[str, str]):
    if tool == "list_claims":
        return handle_list_claims(headers, invocation_id="inv-entry", container=containers.claims)
    if tool == "get_claim":
        return handle_get_claim(
            {"claimId": "CLM-0001"}, headers, invocation_id="inv-entry", container=containers.claims
        )
    if tool == "get_benefits":
        return handle_get_benefits(
            headers,
            invocation_id="inv-entry",
            members_container=containers.members,
            plans_container=containers.plans,
        )
    if tool == "submit_appeal":
        return handle_submit_appeal(
            {"claimId": "CLM-0002", "reason": "x"},
            headers,
            invocation_id="inv-entry",
            claims_container=containers.claims,
            appeals_container=containers.appeals,
        )
    raise AssertionError(f"Unknown tool: {tool}")


ALL_TOOLS = ["list_claims", "get_claim", "get_benefits", "submit_appeal"]


@pytest.mark.parametrize("tool", ALL_TOOLS)
def test_missing_gateway_header_is_refused(
    containers: SimpleNamespace,
    caplog: pytest.LogCaptureFixture,
    tool: str,
):
    caplog.set_level(logging.INFO, logger="ssc07.audit")
    resp = _invoke(tool, containers, gw_headers("M1001", gateway=False))
    assert resp.status == 403
    assert resp.body == {"statusCode": 403, "error": "Not authorized"}
    assert resp.headers[INVOCATION_ID_HEADER] == "inv-entry"
    assert audit_lines(caplog)[-1]["decision"] == "not_gateway"


BAD_TOKENS: dict[str, str | None] = {
    "missing": None,
    "empty": "",
    "not_a_jwt": "not.a.jwt",
    "wrong_key": make_token(key=OTHER_KEY),
    "unknown_kid": make_token(kid="attacker-key"),
    "hs256": make_token(key="shared-secret-shared-secret-shared", alg="HS256"),
    "expired": make_token(exp=1, iat=0),
    "wrong_issuer": make_token(iss="https://login.microsoftonline.com/other-tenant/v2.0"),
    "wrong_audience": make_token(aud="api://az-payer-agent"),
    "wrong_scope": make_token(scp="Member.Access"),
    "substring_scope": make_token(scp="Tools.InvokeAdmin"),
    "missing_oid": make_token(drop=("oid",)),
    "no_member_claim": make_token(drop=(MEMBER_CLAIM,)),
    "blank_member_claim": make_token(member="   "),
    "no_exp": make_token(drop=("exp",)),
}


@pytest.mark.parametrize("tool", ALL_TOOLS)
@pytest.mark.parametrize("case", sorted(BAD_TOKENS))
def test_bad_token_is_refused(
    containers: SimpleNamespace,
    caplog: pytest.LogCaptureFixture,
    tool: str,
    case: str,
):
    caplog.set_level(logging.INFO, logger="ssc07.audit")
    resp = _invoke(tool, containers, gw_headers(token=BAD_TOKENS[case]))
    assert resp.status == 401
    assert resp.body == {"statusCode": 401, "error": "Not authenticated"}
    assert resp.headers[INVOCATION_ID_HEADER] == "inv-entry"
    assert audit_lines(caplog)[-1]["decision"] == "bad_token"
    assert containers.appeals.created == []


def test_unsigned_token_is_refused(containers: SimpleNamespace):
    unsigned = jwt.encode({MEMBER_CLAIM: "M1002", "scp": "Tools.Invoke"}, None, algorithm="none")
    resp = handle_get_claim(
        {"claimId": "CLM-0101"},
        gw_headers(token=unsigned),
        invocation_id="inv-none",
        container=containers.claims,
    )
    assert resp.status == 401


def test_forged_gateway_header_with_member_id_header_gets_nothing(containers: SimpleNamespace):
    resp = handle_get_claim(
        {"claimId": "CLM-0101"},
        gw_headers(extra={"x-member-id": "M1002"}),
        invocation_id="inv-forged-1",
        container=containers.claims,
    )
    assert resp.status == 401


def test_forged_gateway_header_with_own_token_reaches_only_own_data(containers: SimpleNamespace):
    resp = handle_get_claim(
        {"claimId": "CLM-0101", "memberId": "M1002"},
        gw_headers("M1001"),
        invocation_id="inv-forged-2",
        container=containers.claims,
    )
    assert resp.status == 404
    assert resp.body == {"statusCode": 404, "error": "Claim not found"}


def test_token_is_never_logged(containers: SimpleNamespace, caplog: pytest.LogCaptureFixture):
    caplog.set_level(logging.INFO, logger="ssc07.audit")
    good_token = make_token("M1001")
    handle_get_claim(
        {"claimId": "CLM-0001"},
        gw_headers(token=good_token),
        invocation_id="inv-nolog-1",
        container=containers.claims,
    )
    handle_get_claim(
        {"claimId": "CLM-0001"},
        gw_headers(token=make_token(key=OTHER_KEY)),
        invocation_id="inv-nolog-2",
        container=containers.claims,
    )
    combined = "\n".join(record.getMessage() for record in caplog.records)
    assert good_token not in combined
    assert good_token.split(".")[2] not in combined


def test_jwks_uri_derivation(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("MEMBER_TOKEN_JWKS_URI", raising=False)
    monkeypatch.setenv("MEMBER_TOKEN_ISSUER", "https://login.microsoftonline.com/tid-1/v2.0")
    assert member_token.jwks_uri() == "https://login.microsoftonline.com/tid-1/discovery/v2.0/keys"

    monkeypatch.setenv("MEMBER_TOKEN_JWKS_URI", "https://example.invalid/keys")
    assert member_token.jwks_uri() == "https://example.invalid/keys"


def test_entra_v2_guid_audience_and_extn_array_claim(
    containers: SimpleNamespace,
    monkeypatch: pytest.MonkeyPatch,
):
    tools_guid = "8e696966-8346-4892-9c6a-c91cbc848179"
    monkeypatch.setenv("MEMBER_TOKEN_AUDIENCE", f"{tools_guid},api://az-payer-tools")
    tok = make_token(
        drop=(member_token.member_claim(),),
        aud=tools_guid,
        **{"extn.member_id": ["M1001"]},
    )
    resp = handle_get_claim(
        {"claimId": "CLM-0001"},
        gw_headers(token=tok),
        invocation_id="inv-v2-1",
        container=containers.claims,
    )
    assert resp.status == 200
    assert resp.body["claim"]["claimId"] == "CLM-0001"


@pytest.mark.parametrize("bad_extn", [[], ["M1001", "M1002"], [""], [123]])
def test_entra_v2_extn_array_rejects_empty_or_ambiguous(bad_extn: list[Any]):
    tok = make_token(
        drop=(member_token.member_claim(),),
        **{"extn.member_id": bad_extn},
    )
    with pytest.raises(member_token.InvalidMemberToken):
        member_token.verify(tok)
