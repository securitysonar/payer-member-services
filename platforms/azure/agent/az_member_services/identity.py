"""Inbound member identity verification inside the Foundry Hosted Agent (SSC-04, SSC-07).

Microsoft Foundry's front-end proxy authenticates ``Authorization`` against
``https://ai.azure.com`` and strips ``Authorization`` before routing requests into
the Hosted Agent container. With Foundry container protocol ``2.0.0+``, the client
forwards the member's Entra access token (``aud == api://az-payer-agent``,
``scp == Member.Access``) in the ``x-client-member-token`` header.

This module verifies that JWT independently against Entra ID's JWKS and fails closed
to ``ANONYMOUS`` on any error: RS256 only, issuer, audience, expiry, required scope,
``oid``/``sub``, and the admin-assigned ``extension_<appId>_member_id`` claim.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

import jwt

from az_member_services import config

logger = logging.getLogger(__name__)

MEMBER_TOKEN_HEADER = "x-client-member-token"  # noqa: S105 (HTTP header name, not a secret)
LEEWAY_SECONDS = 5
REQUIRED_CLAIMS = ["exp", "iat", "iss", "aud", "sub", "oid", "scp"]


@dataclass(frozen=True)
class MemberIdentity:
    member_id: str
    oid: str
    sub: str
    uti: str
    member_token: str = field(repr=False)

    @property
    def is_authenticated(self) -> bool:
        return bool(self.member_id and self.oid and self.sub and self.member_token)


ANONYMOUS = MemberIdentity(member_id="", oid="", sub="", uti="", member_token="")


class InvalidToken(Exception):
    """Raised when the forwarded member token fails any verification check."""


def jwks_uri(cfg: config.Config | None = None) -> str:
    loaded = cfg or config.load()
    if loaded.jwks_uri:
        return loaded.jwks_uri
    if loaded.issuer.endswith("/v2.0"):
        return f"{loaded.issuer[:-5]}/discovery/v2.0/keys"
    return f"{loaded.issuer}/.well-known/jwks.json"


@lru_cache(maxsize=1)
def jwks_client() -> jwt.PyJWKClient:
    return jwt.PyJWKClient(jwks_uri(), lifespan=3600, timeout=5)


def _allowed_audiences(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def extract_member_id(claims: Mapping[str, Any], claim_name: str) -> str:
    """Extract a single non-empty member ID from scalar or Entra v2 ``extn.member_id`` list."""
    raw = claims.get(claim_name)
    if raw is None and (claim_name.startswith("extension_") or claim_name == "member_id"):
        raw = claims.get("extn.member_id")
    if isinstance(raw, list):
        if len(raw) != 1 or not isinstance(raw[0], str) or not raw[0].strip():
            raise InvalidToken("no_member_id")
        return raw[0].strip()
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    raise InvalidToken("no_member_id")


def verify_member_token(token: str, cfg: config.Config | None = None) -> dict[str, Any]:
    """Verify the member's ``api://az-payer-agent`` JWT or raise ``InvalidToken``."""
    loaded = cfg or config.load()
    if not isinstance(token, str) or not token.strip():
        raise InvalidToken("missing")
    try:
        key = jwks_client().get_signing_key_from_jwt(token)
        claims: dict[str, Any] = jwt.decode(
            token,
            key.key,
            algorithms=["RS256"],
            issuer=loaded.issuer,
            audience=_allowed_audiences(loaded.agent_audience),
            leeway=LEEWAY_SECONDS,
            options={"require": REQUIRED_CLAIMS},
        )
    except jwt.PyJWTError as exc:
        raise InvalidToken(type(exc).__name__) from exc

    scp = claims.get("scp")
    if not isinstance(scp, str) or loaded.agent_scope not in scp.split():
        raise InvalidToken("missing_scope")

    for claim in ("oid", "sub"):
        val = claims.get(claim)
        if not isinstance(val, str) or not val.strip():
            raise InvalidToken(f"missing_{claim}")

    extract_member_id(claims, loaded.member_id_claim)
    return claims


def from_headers(
    headers: Mapping[str, str] | None,
    cfg: config.Config | None = None,
) -> MemberIdentity:
    """Return verified ``MemberIdentity`` from ``x-client-member-token``, else ``ANONYMOUS``."""
    loaded = cfg or config.load()
    lowered = {str(k).lower(): v for k, v in (headers or {}).items()}
    raw = lowered.get(MEMBER_TOKEN_HEADER)
    if not isinstance(raw, str) or not raw.strip():
        return ANONYMOUS
    token = raw.strip()
    if token.lower().startswith("bearer "):
        token = token.split(" ", 1)[1].strip()
    try:
        claims = verify_member_token(token, loaded)
    except InvalidToken as exc:
        logger.warning("member identity rejected: %s", exc)
        return ANONYMOUS
    return MemberIdentity(
        member_id=extract_member_id(claims, loaded.member_id_claim),
        oid=claims["oid"].strip(),
        sub=claims["sub"].strip(),
        uti=str(claims.get("uti") or claims.get("jti") or ""),
        member_token=token,
    )
