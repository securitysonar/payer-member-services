"""Verify the member's Entra OBO delegated access token inside the backend (SSC-07).

APIM validates the OBO token at the gateway and forwards it in ``x-member-token``,
overwriting any caller-supplied value. Each Function App independently verifies
that JWT against Entra ID's published JWKS and derives the calling member solely
from the configured admin-assigned directory extension claim
(``extension_<appClientIdNoHyphens>_member_id``).

The backend therefore trusts no header or request argument for identity: a direct
caller that bypasses APIM still cannot read another member's data without a token
Entra ID signed for that member, and any direct call produces an unjoined
``InvocationId`` caught by the SSC-14 WORM audit join.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from functools import lru_cache
from typing import Any

import jwt

TOKEN_HEADER = "x-member-token"  # noqa: S105 (HTTP header name, not a secret)
DEFAULT_REQUIRED_SCOPE = "Tools.Invoke"
LEEWAY_SECONDS = 5
REQUIRED_CLAIMS = ["exp", "iat", "iss", "aud", "sub", "oid", "scp"]


class InvalidMemberToken(Exception):
    """The token is missing, unverifiable, wrong-audience/scope, or lacks member ID."""


def issuer() -> str:
    return os.environ["MEMBER_TOKEN_ISSUER"].rstrip("/")


def audience() -> str:
    return os.environ["MEMBER_TOKEN_AUDIENCE"]


def audiences() -> list[str]:
    """Return allowed JWT audiences (comma-separated AppId GUID and/or URI)."""
    return [item.strip() for item in audience().split(",") if item.strip()]


def extract_member_id(claims: Mapping[str, Any], claim_name: str | None = None) -> str:
    """Extract a single non-empty member ID from scalar or Entra v2 ``extn.member_id`` list."""
    name = claim_name or member_claim()
    raw = claims.get(name)
    if raw is None and (name.startswith("extension_") or name == "member_id"):
        raw = claims.get("extn.member_id")
    if isinstance(raw, list):
        if len(raw) != 1 or not isinstance(raw[0], str) or not raw[0].strip():
            raise InvalidMemberToken("no_member_id")
        return raw[0].strip()
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    raise InvalidMemberToken("no_member_id")


def member_claim() -> str:
    return os.environ["MEMBER_ID_CLAIM"]


def required_scope() -> str:
    return os.environ.get("MEMBER_TOKEN_SCOPE", DEFAULT_REQUIRED_SCOPE)


def jwks_uri() -> str:
    explicit = os.environ.get("MEMBER_TOKEN_JWKS_URI", "").strip()
    if explicit:
        return explicit
    iss = issuer()
    if iss.endswith("/v2.0"):
        return f"{iss[:-5]}/discovery/v2.0/keys"
    return f"{iss}/.well-known/jwks.json"


@lru_cache(maxsize=1)
def jwks_client() -> jwt.PyJWKClient:
    return jwt.PyJWKClient(jwks_uri(), lifespan=3600, timeout=5)


def verify(token: str | None) -> dict[str, Any]:
    """Return the verified claims of a member's Entra OBO token, or raise InvalidMemberToken."""
    if not isinstance(token, str) or not token.strip():
        raise InvalidMemberToken("missing")
    try:
        signing_key = jwks_client().get_signing_key_from_jwt(token)
        claims: dict[str, Any] = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=audiences(),
            issuer=issuer(),
            leeway=LEEWAY_SECONDS,
            options={"require": REQUIRED_CLAIMS},
        )
    except jwt.PyJWTError as exc:
        raise InvalidMemberToken(type(exc).__name__) from exc

    scp = claims.get("scp")
    if not isinstance(scp, str) or required_scope() not in scp.split():
        raise InvalidMemberToken("missing_scope")

    for field in ("sub", "oid"):
        val = claims.get(field)
        if not isinstance(val, str) or not val.strip():
            raise InvalidMemberToken(f"missing_{field}")

    extract_member_id(claims)
    return claims
