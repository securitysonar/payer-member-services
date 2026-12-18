"""Shared AWS test helpers (no real AWS credentials or network)."""

from __future__ import annotations

import os
import time
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

AWS_ISSUER = "https://cognito-idp.us-east-2.amazonaws.com/us-east-2_TestPool"
AWS_AUDIENCE = "test-app-client"

# Safe import-time defaults for boto3 DynamoDB table construction (unique to AWS).
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-2")
os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
os.environ.setdefault("AWS_CONFIG_FILE", os.devnull)
os.environ.setdefault("AWS_SHARED_CREDENTIALS_FILE", os.devnull)
os.environ.setdefault("CLAIMS_TABLE", "claims")
os.environ.setdefault("MEMBERS_TABLE", "members")
os.environ.setdefault("PLANS_TABLE", "plans")
os.environ.setdefault("APPEALS_TABLE", "appeals")
os.environ.pop("AWS_PROFILE", None)
os.environ.pop("AWS_SESSION_TOKEN", None)

AWS_ENV = {
    "AWS_DEFAULT_REGION": "us-east-2",
    "AWS_ACCESS_KEY_ID": "testing",
    "AWS_SECRET_ACCESS_KEY": "testing",
    "AWS_CONFIG_FILE": os.devnull,
    "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
    "CLAIMS_TABLE": "claims",
    "MEMBERS_TABLE": "members",
    "PLANS_TABLE": "plans",
    "APPEALS_TABLE": "appeals",
    "MEMBER_TOKEN_ISSUER": AWS_ISSUER,
    "MEMBER_TOKEN_AUDIENCE": AWS_AUDIENCE,
}

POOL_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
POOL_KID = "pool-key-1"


class FakeJwksClient:
    """Serves the pool's one public key by kid, like PyJWKClient."""

    def get_signing_key_from_jwt(self, token: str) -> jwt.PyJWK:
        kid = jwt.get_unverified_header(token).get("kid")
        if kid != POOL_KID:
            raise jwt.PyJWKClientError(f"Unable to find a signing key that matches: {kid}")
        return jwt.PyJWK.from_dict(
            {
                **jwt.algorithms.RSAAlgorithm.to_jwk(POOL_KEY.public_key(), as_dict=True),
                "kid": POOL_KID,
                "alg": "RS256",
                "use": "sig",
            }
        )


def make_token(
    member: str = "M1001",
    *,
    key: object = POOL_KEY,
    kid: str = POOL_KID,
    alg: str = "RS256",
    drop: tuple[str, ...] = (),
    **claims: object,
) -> str:
    now = int(time.time())
    body: dict[str, object] = {
        "sub": f"sub-{member}",
        "iss": AWS_ISSUER,
        "aud": AWS_AUDIENCE,
        "token_use": "id",
        "custom:member_id": member,
        "iat": now,
        "exp": now + 3600,
        "jti": str(uuid.uuid4()),
        **claims,
    }
    for name in drop:
        body.pop(name, None)
    return jwt.encode(body, key, algorithm=alg, headers={"kid": kid})  # type: ignore[arg-type]


def make_access_token(member: str = "M1001", **claims: object) -> str:
    """A Cognito-style access token: client_id instead of aud, no custom claims."""
    merged = {"token_use": "access", "client_id": AWS_AUDIENCE, **claims}
    return make_token(member, drop=("aud", "custom:member_id"), **merged)
