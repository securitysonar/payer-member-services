"""Shared Azure test helpers (no real Azure calls, local RSA stand-in for Entra JWKS)."""

from __future__ import annotations

import time
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

TENANT_ID = "00000000-0000-0000-0000-000000000001"
MEMBER_CLAIM = "extension_deadbeef1234567890abcdef12345678_member_id"
ISSUER = f"https://login.microsoftonline.com/{TENANT_ID}/v2.0"

AZURE_ENV = {
    "COSMOS_ENDPOINT": "https://cosmos-test.documents.azure.com:443/",
    "COSMOS_DATABASE": "neptune-healthcare",
    "MEMBER_TOKEN_ISSUER": ISSUER,
    "MEMBER_TOKEN_AUDIENCE": "api://az-payer-tools",
    "MEMBER_TOKEN_SCOPE": "Tools.Invoke",
    "MEMBER_ID_CLAIM": MEMBER_CLAIM,
    "NEPTUNE_OBO_CLIENT_ID": "22222222-2222-2222-2222-222222222222",
    "TOOLS_SCOPE": "api://az-payer-tools/Tools.Invoke",
    "GATEWAY_URL": "https://apim-test.azure-api.net/mcp/member-services/mcp",
    "NEPTUNE_MODEL_ENDPOINT": "https://foundry-test.cognitiveservices.azure.com/",
    "MODEL_DEPLOYMENT": "gpt-4.1",
}

ENTRA_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ENTRA_KID = "entra-key-1"


class FakeJwksClient:
    """Serves the test tenant's public key by kid, like PyJWKClient."""

    def get_signing_key_from_jwt(self, token: str) -> jwt.PyJWK:
        kid = jwt.get_unverified_header(token).get("kid")
        if kid != ENTRA_KID:
            raise jwt.PyJWKClientError(f"Unable to find a signing key that matches: {kid}")
        return jwt.PyJWK.from_dict(
            {
                **jwt.algorithms.RSAAlgorithm.to_jwk(ENTRA_KEY.public_key(), as_dict=True),
                "kid": ENTRA_KID,
                "alg": "RS256",
                "use": "sig",
            }
        )


def make_token(
    member: str = "M1001",
    *,
    key: object = ENTRA_KEY,
    kid: str = ENTRA_KID,
    alg: str = "RS256",
    drop: tuple[str, ...] = (),
    **claims: object,
) -> str:
    now = int(time.time())
    body: dict[str, object] = {
        "sub": f"sub-{member}",
        "oid": f"oid-{member}",
        "iss": ISSUER,
        "aud": "api://az-payer-tools",
        "scp": "Tools.Invoke",
        MEMBER_CLAIM: member,
        "iat": now,
        "exp": now + 3600,
        "uti": str(uuid.uuid4()),
        **claims,
    }
    for name in drop:
        body.pop(name, None)
    return jwt.encode(body, key, algorithm=alg, headers={"kid": kid})  # type: ignore[arg-type]


def make_agent_token(member: str = "M1001", **kwargs: object) -> str:
    """Entra access token scoped to the Hosted Agent (api://az-payer-agent)."""
    kwargs.setdefault("aud", "api://az-payer-agent")
    kwargs.setdefault("scp", "Member.Access")
    return make_token(member, **kwargs)
