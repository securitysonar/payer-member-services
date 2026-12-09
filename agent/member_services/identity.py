"""Who the member is, from the two tokens the client sends (SSC-07).

The client calls the Runtime with the member's access token in
``Authorization``, which the Runtime's JWT authorizer checks, and the member's
ID token in ``X-Amzn-Bedrock-AgentCore-Runtime-Custom-Id-Token``, which the
Runtime passes through without checking. This module verifies both tokens
itself and fails closed: anything short of two valid tokens for the same user
from this pool and app client gives ``ANONYMOUS``.

Checks on each token: RS256 only, signature against the pool's JWKS, issuer,
expiry, ``token_use``. The access token's ``client_id`` and the ID token's
``aud`` must be the app client. Both tokens must have the same ``sub``, so a
member can't pair their own access token with someone else's ID token. The
member comes only from the ID token's ``custom:member_id``.
"""

import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import lru_cache

import jwt

from member_services import config

logger = logging.getLogger(__name__)

ID_TOKEN_HEADER = "X-Amzn-Bedrock-AgentCore-Runtime-Custom-Id-Token"  # noqa: S105
MEMBER_CLAIM = "custom:member_id"
LEEWAY_SECONDS = 5


@dataclass(frozen=True)
class MemberIdentity:
    member_id: str
    sub: str
    id_token: str = field(repr=False)

    @property
    def is_authenticated(self) -> bool:
        return bool(self.member_id and self.sub and self.id_token)


ANONYMOUS = MemberIdentity(member_id="", sub="", id_token="")


class InvalidToken(Exception):
    pass


@lru_cache(maxsize=1)
def jwks_client() -> jwt.PyJWKClient:
    url = f"{config.load().issuer}/.well-known/jwks.json"
    return jwt.PyJWKClient(url, lifespan=3600, timeout=5)


def _verify(token: str, kind: str) -> dict:
    """kind is the expected token_use: "access" or "id"."""
    cfg = config.load()
    is_id = kind == "id"
    try:
        key = jwks_client().get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            key.key,
            algorithms=["RS256"],
            issuer=cfg.issuer,
            audience=cfg.client_id if is_id else None,
            leeway=LEEWAY_SECONDS,
            options={
                "require": ["exp", "iat", "iss", "sub", "token_use"],
                "verify_aud": is_id,
            },
        )
    except jwt.PyJWTError as exc:
        raise InvalidToken(f"{kind}: {type(exc).__name__}") from exc
    if claims.get("token_use") != kind:
        raise InvalidToken(f"{kind}: wrong token_use")
    if not is_id and claims.get("client_id") != cfg.client_id:
        raise InvalidToken("access: wrong client_id")
    return claims


def _bearer(value: str | None) -> str:
    if not isinstance(value, str) or not value.lower().startswith("bearer "):
        return ""
    return value.split(" ", 1)[1].strip()


def from_headers(headers: Mapping[str, str] | None) -> MemberIdentity:
    """Verified member identity from the Runtime request headers, else ANONYMOUS."""
    lowered = {str(k).lower(): v for k, v in (headers or {}).items()}
    access = _bearer(lowered.get("authorization"))
    id_token = lowered.get(ID_TOKEN_HEADER.lower()) or ""
    if not access or not isinstance(id_token, str) or not id_token.strip():
        return ANONYMOUS
    id_token = id_token.strip()
    try:
        access_claims = _verify(access, "access")
        id_claims = _verify(id_token, "id")
    except InvalidToken as exc:
        logger.warning("identity rejected: %s", exc)
        return ANONYMOUS
    if access_claims["sub"] != id_claims["sub"]:
        logger.warning("identity rejected: access and ID tokens belong to different users")
        return ANONYMOUS
    member = id_claims.get(MEMBER_CLAIM)
    if not isinstance(member, str) or not member.strip():
        logger.warning("identity rejected: ID token has no member ID")
        return ANONYMOUS
    return MemberIdentity(member_id=member.strip(), sub=id_claims["sub"], id_token=id_token)
