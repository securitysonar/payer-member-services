"""Cloud-agnostic unit tests for core/neptune_core (requires ZERO cloud SDKs)."""

from __future__ import annotations

import time
import uuid
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from neptune_core import agent as core_agent
from neptune_core import domain
from neptune_core.proof import discover_platforms
from neptune_core.security.audit_join import evaluate_audit_join
from neptune_core.security.jwt_verifier import InvalidMemberToken, JwtVerifier, TokenPolicy
from neptune_core.security.tool_guard import (
    LOGIN_REQUIRED,
    REASON_REQUIRED,
    TOOL_NOT_PERMITTED,
    CoreToolGuard,
)
from neptune_core.seed import load_seed

REPO_ROOT = Path(__file__).resolve().parents[2]
TEST_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KID = "core-key-1"


class _FakeJwks:
    def get_signing_key_from_jwt(self, token: str) -> jwt.PyJWK:
        if jwt.get_unverified_header(token).get("kid") != KID:
            raise jwt.PyJWKClientError("unknown kid")
        return jwt.PyJWK.from_dict(
            {
                **jwt.algorithms.RSAAlgorithm.to_jwk(TEST_KEY.public_key(), as_dict=True),
                "kid": KID,
                "alg": "RS256",
                "use": "sig",
            }
        )


def _sign(claims: dict[str, Any], *, key: object = TEST_KEY, alg: str = "RS256") -> str:
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": KID})  # type: ignore[arg-type]


class _MemoryStore:
    def __init__(self) -> None:
        self.members = {m["memberId"]: m for m in load_seed("members")}
        self.plans = {p["planId"]: p for p in load_seed("plans")}
        self.claims = {(c["memberId"], c["claimId"]): c for c in load_seed("claims")}
        self.appeals: list[dict[str, Any]] = []

    def list_claims(self, member_id: str) -> list[dict[str, Any]]:
        return [c for (mid, _), c in self.claims.items() if mid == member_id]

    def get_claim(self, member_id: str, claim_id: str) -> dict[str, Any] | None:
        return self.claims.get((member_id, claim_id))

    def get_member(self, member_id: str) -> dict[str, Any] | None:
        return self.members.get(member_id)

    def get_plan(self, plan_id: str) -> dict[str, Any] | None:
        return self.plans.get(plan_id)

    def create_appeal(self, appeal: dict[str, Any]) -> None:
        self.appeals.append(appeal)


def test_seed_data_single_source_of_truth():
    assert len(load_seed("members")) == 3
    assert len(load_seed("plans")) == 2
    assert len(load_seed("claims")) == 6
    assert "Neptune Healthcare" in core_agent.SYSTEM_PROMPT


def test_discover_all_five_platforms():
    platforms = discover_platforms(REPO_ROOT)
    assert set(platforms) == {"aws", "azure", "gcp", "oci", "onug-plane"}
    assert platforms["aws"].status == "live-verified"
    assert platforms["azure"].status == "live-verified"
    assert "DGX Spark" in platforms["onug-plane"].display_name


def test_jwt_verifier_supports_cognito_entra_and_airgapped_local_oidc():
    now = int(time.time())

    # 1. Entra OBO policy
    entra_policy = TokenPolicy(
        issuer="https://login.microsoftonline.com/tid/v2.0",
        audience="api://az-payer-tools",
        member_claim="extension_abc_member_id",
        required_scope="Tools.Invoke",
        require_oid=True,
    )
    assert (
        entra_policy.resolved_jwks_uri()
        == "https://login.microsoftonline.com/tid/discovery/v2.0/keys"
    )
    verifier = JwtVerifier(entra_policy, jwks_client=_FakeJwks())
    good = _sign(
        {
            "iss": entra_policy.issuer,
            "aud": entra_policy.audience,
            "sub": "sub-1",
            "oid": "oid-1",
            "scp": "Tools.Invoke",
            "extension_abc_member_id": "M1001",
            "iat": now,
            "exp": now + 600,
        }
    )
    assert verifier.verify(good)["extension_abc_member_id"] == "M1001"

    # Wrong key fails closed
    bad_key = _sign(
        {
            "iss": entra_policy.issuer,
            "aud": entra_policy.audience,
            "sub": "sub-1",
            "oid": "oid-1",
            "scp": "Tools.Invoke",
            "extension_abc_member_id": "M1001",
            "iat": now,
            "exp": now + 600,
        },
        key=OTHER_KEY,
    )
    with pytest.raises(InvalidMemberToken):
        verifier.verify(bad_key)

    # 2. Local air-gapped DGX Spark OIDC policy with explicit internal JWKS URI
    spark_policy = TokenPolicy(
        issuer="https://oidc.spark.local/realms/neptune",
        audience="onug-mcp-gateway",
        member_claim="member_id",
        jwks_uri="https://oidc.spark.local/realms/neptune/protocol/openid-connect/certs",
    )
    assert spark_policy.resolved_jwks_uri().endswith("/certs")
    spark_verifier = JwtVerifier(spark_policy, jwks_client=_FakeJwks())
    spark_tok = _sign(
        {
            "iss": spark_policy.issuer,
            "aud": spark_policy.audience,
            "sub": "spark-sub-1",
            "member_id": "M1001",
            "iat": now,
            "exp": now + 600,
            "jti": str(uuid.uuid4()),
        }
    )
    assert spark_verifier.verify(spark_tok)["member_id"] == "M1001"


def test_core_tool_guard_and_domain_ownership():
    guard = CoreToolGuard(authenticated=True)
    d = guard.check("claims___get_claim", {"claimId": "CLM-0001", "memberId": "M1002"})
    assert d.allowed and d.sanitized_args == {"claimId": "CLM-0001"}
    assert guard.check("unknown_tool", {}).reason == TOOL_NOT_PERMITTED
    assert (
        guard.check("submit_appeal", {"claimId": "CLM-0002", "reason": ""}).reason
        == REASON_REQUIRED
    )
    assert CoreToolGuard(authenticated=False).check("list_claims", {}).reason == LOGIN_REQUIRED

    store = _MemoryStore()
    status, data = domain.list_member_claims(store, "M1001")
    assert status == 200
    assert [c["claimId"] for c in data["claims"]] == ["CLM-0003", "CLM-0002", "CLM-0001"]

    # Cross-member claim lookup returns 404, never 403
    assert domain.get_member_claim(store, "M1001", "CLM-0101")[0] == 404
    assert domain.get_member_benefits(store, "M1003")[1]["plan"]["planId"] == "PLN-BRONZE-HMO"
    assert domain.submit_member_appeal(store, "M1001", "CLM-0102", "denied")[0] == 404
    assert store.appeals == []
    assert domain.submit_member_appeal(store, "M1001", "CLM-0002", "approved")[0] == 200
    assert len(store.appeals) == 1


def test_core_audit_join_handles_both_aws_and_azure_records():
    backend = [
        {
            "gatewayRequestId": "gw-1",
            "invocationId": "exec-1",
            "caller": "M1001",
            "oid": "oid-a",
            "uti": "tok-1",
            "tool": "get_claim",
            "decision": "allow",
        },
        {
            "gatewayRequestId": "gw-1",
            "invocationId": "exec-replay",
            "caller": "M1001",
            "oid": "oid-a",
            "uti": "tok-1",
            "tool": "get_claim",
            "decision": "allow",
        },
    ]
    gateway = [
        {
            "gatewayRequestId": "gw-1",
            "downstreamRequestIds": ["exec-1"],
            "oid": "oid-a",
            "uti": "tok-1",
            "responseCode": 200,
        },
        {"gatewayRequestId": "gw-denied", "responseCode": 403},
    ]
    res = evaluate_audit_join(backend, gateway, {"oid-a": "M1001"})
    assert [r["executionId"] for r in res["joined"]] == ["exec-1"]
    assert [r["executionId"] for r in res["bypasses"]] == ["exec-replay"]
    assert len(res["upstream_refused"]) == 1
