"""Policy-driven RS256 JWT verifier for Cognito, Entra ID, GCP, OCI, and air-gapped OIDC.

Supports both cloud IdPs and local/private JWKS endpoints (including custom CA bundles
for air-gapped DGX Spark ``onug-plane`` deployments). Never logs or returns raw tokens
in error messages.
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass
from typing import Any

import jwt


class InvalidMemberToken(Exception):
    """Raised when a member JWT fails any signature, claim, or scope check."""


@dataclass(frozen=True)
class TokenPolicy:
    issuer: str
    audience: str
    member_claim: str
    jwks_uri: str = ""
    required_scope: str | None = None
    token_use: str | None = None
    require_oid: bool = False
    leeway_seconds: int = 5
    ca_bundle: str | None = None

    def resolved_jwks_uri(self) -> str:
        if self.jwks_uri.strip():
            return self.jwks_uri.strip()
        iss = self.issuer.rstrip("/")
        if iss.endswith("/v2.0"):
            return f"{iss[:-5]}/discovery/v2.0/keys"
        return f"{iss}/.well-known/jwks.json"


class JwtVerifier:
    """Strict RS256 JWT verifier parameterized by ``TokenPolicy``."""

    def __init__(self, policy: TokenPolicy, jwks_client: Any | None = None) -> None:
        self._policy = policy
        if jwks_client is not None:
            self._jwks = jwks_client
        else:
            ssl_ctx = (
                ssl.create_default_context(cafile=policy.ca_bundle)
                if policy.ca_bundle
                else None
            )
            self._jwks = jwt.PyJWKClient(
                policy.resolved_jwks_uri(),
                lifespan=3600,
                timeout=5,
                ssl_context=ssl_ctx,
            )

    def verify(self, token: str | None) -> dict[str, Any]:
        if not isinstance(token, str) or not token.strip():
            raise InvalidMemberToken("missing")
        required = ["exp", "iat", "iss", "aud", "sub"]
        if self._policy.token_use:
            required.append("token_use")
        if self._policy.required_scope:
            required.append("scp")
        if self._policy.require_oid:
            required.append("oid")

        try:
            signing_key = self._jwks.get_signing_key_from_jwt(token)
            claims: dict[str, Any] = jwt.decode(
                token,
                signing_key.key,
                algorithms=["RS256"],
                audience=self._policy.audience,
                issuer=self._policy.issuer.rstrip("/"),
                leeway=self._policy.leeway_seconds,
                options={"require": required},
            )
        except jwt.PyJWTError as exc:
            raise InvalidMemberToken(type(exc).__name__) from exc

        if self._policy.token_use and claims.get("token_use") != self._policy.token_use:
            raise InvalidMemberToken("wrong_token_use")

        if self._policy.required_scope:
            scp = claims.get("scp")
            if not isinstance(scp, str) or self._policy.required_scope not in scp.split():
                raise InvalidMemberToken("missing_scope")

        for field in ("sub", *(["oid"] if self._policy.require_oid else [])):
            val = claims.get(field)
            if not isinstance(val, str) or not val.strip():
                raise InvalidMemberToken(f"missing_{field}")

        member = claims.get(self._policy.member_claim)
        if not isinstance(member, str) or not member.strip():
            raise InvalidMemberToken("no_member_id")
        return claims
