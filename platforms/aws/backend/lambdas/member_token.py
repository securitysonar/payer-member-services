"""Verify the member's Cognito ID token inside the backend (SSC-07).

The Gateway's interceptor forwards the member's ID token in ``x-member-token``.
Each function verifies that token itself, against the user pool's published
keys, and takes the member only from its ``custom:member_id`` claim. The
backend therefore trusts no header or client context for identity: a caller
that invokes a function directly, with a forged client context, still needs a
token Cognito signed for that member.
"""

import os
from functools import lru_cache

import jwt

TOKEN_HEADER = "x-member-token"  # noqa: S105 (header name, not a secret)
MEMBER_CLAIM = "custom:member_id"
LEEWAY_SECONDS = 5
REQUIRED_CLAIMS = ["exp", "iat", "iss", "aud", "sub", "token_use"]


class InvalidMemberToken(Exception):
    """The token is missing, unverifiable, or not a member's ID token."""


def issuer() -> str:
    return os.environ["MEMBER_TOKEN_ISSUER"]


def audience() -> str:
    return os.environ["MEMBER_TOKEN_AUDIENCE"]


@lru_cache(maxsize=1)
def jwks_client() -> jwt.PyJWKClient:
    return jwt.PyJWKClient(f"{issuer()}/.well-known/jwks.json", lifespan=3600, timeout=5)


def verify(token: str) -> dict:
    """Return the verified claims of a member's ID token, or raise InvalidMemberToken."""
    if not isinstance(token, str) or not token.strip():
        raise InvalidMemberToken("missing")
    try:
        signing_key = jwks_client().get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=audience(),
            issuer=issuer(),
            leeway=LEEWAY_SECONDS,
            options={"require": REQUIRED_CLAIMS},
        )
    except jwt.PyJWTError as exc:
        raise InvalidMemberToken(type(exc).__name__) from exc
    if claims.get("token_use") != "id":
        raise InvalidMemberToken("not_id_token")
    member = claims.get(MEMBER_CLAIM)
    if not isinstance(member, str) or not member.strip():
        raise InvalidMemberToken("no_member_id")
    return claims
