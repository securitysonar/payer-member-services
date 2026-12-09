"""Shared test setup: no real AWS, and a local stand-in for the user pool's keys."""

import os
import time
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

# Never use real AWS credentials or config in unit tests.
os.environ.update(
    AWS_DEFAULT_REGION="us-east-2",
    AWS_ACCESS_KEY_ID="testing",
    AWS_SECRET_ACCESS_KEY="testing",
    AWS_CONFIG_FILE=os.devnull,
    AWS_SHARED_CREDENTIALS_FILE=os.devnull,
    CLAIMS_TABLE="claims",
    MEMBERS_TABLE="members",
    PLANS_TABLE="plans",
    APPEALS_TABLE="appeals",
    MEMBER_TOKEN_ISSUER="https://cognito-idp.us-east-2.amazonaws.com/us-east-2_TestPool",
    MEMBER_TOKEN_AUDIENCE="test-app-client",
)
os.environ.pop("AWS_PROFILE", None)
os.environ.pop("AWS_SESSION_TOKEN", None)

POOL_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
POOL_KID = "pool-key-1"


class FakeJwksClient:
    """Serves the pool's one public key by kid, like PyJWKClient."""

    def get_signing_key_from_jwt(self, token):
        kid = jwt.get_unverified_header(token).get("kid")
        if kid != POOL_KID:
            raise jwt.PyJWKClientError(f"Unable to find a signing key that matches: {kid}")
        return jwt.PyJWK.from_dict(
            {**jwt.algorithms.RSAAlgorithm.to_jwk(POOL_KEY.public_key(), as_dict=True),
             "kid": POOL_KID, "alg": "RS256", "use": "sig"}
        )


def make_token(member="M1001", *, key=POOL_KEY, kid=POOL_KID, alg="RS256", drop=(), **claims):
    now = int(time.time())
    body = {
        "sub": f"sub-{member}",
        "iss": os.environ["MEMBER_TOKEN_ISSUER"],
        "aud": os.environ["MEMBER_TOKEN_AUDIENCE"],
        "token_use": "id",
        "custom:member_id": member,
        "iat": now,
        "exp": now + 3600,
        "jti": str(uuid.uuid4()),
        **claims,
    }
    for name in drop:
        body.pop(name, None)
    return jwt.encode(body, key, algorithm=alg, headers={"kid": kid})


def make_access_token(member="M1001", **claims):
    """A Cognito-style access token: client_id instead of aud, no custom claims."""
    claims = {"token_use": "access", "client_id": os.environ["MEMBER_TOKEN_AUDIENCE"], **claims}
    return make_token(member, drop=("aud", "custom:member_id"), **claims)


@pytest.fixture(autouse=True)
def fake_jwks(monkeypatch):
    import member_token
    from member_services import identity

    monkeypatch.setattr(member_token, "jwks_client", lambda: FakeJwksClient())
    monkeypatch.setattr(identity, "jwks_client", lambda: FakeJwksClient())
