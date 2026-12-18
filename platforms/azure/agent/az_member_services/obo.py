"""Secretless OAuth 2.0 On-Behalf-Of (OBO) exchange for tool gateway tokens (SSC-03, SSC-07).

Exchanges the verified incoming member JWT (``aud == api://az-payer-agent``) for a
narrowly scoped delegated access token (``aud == api://az-payer-tools``,
``scp == Tools.Invoke``) using a Managed Identity / Entra Agent Identity federated
assertion (``api://AzureADTokenExchange``) — zero static client secrets.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from functools import lru_cache
from typing import Any

import httpx
import jwt
import msal
from azure.identity import DefaultAzureCredential

from az_member_services import config
from az_member_services.identity import MemberIdentity

logger = logging.getLogger(__name__)
FIC_SCOPE = "api://AzureADTokenExchange/.default"
KEYVAULT_SCOPE = "https://vault.azure.net/.default"


class OboExchangeError(Exception):
    """Raised when Entra OBO token exchange fails (never includes raw tokens)."""


def _default_assertion() -> str:
    cred = DefaultAzureCredential()
    return cred.get_token(FIC_SCOPE).token


@lru_cache(maxsize=2)
def _fetch_vault_secret(vault_uri: str, secret_name: str) -> str:
    """Fetch the OBO client credential from RBAC-only Azure Key Vault (SSC-03)."""
    token = DefaultAzureCredential().get_token(KEYVAULT_SCOPE).token
    url = f"{vault_uri.rstrip('/')}/secrets/{secret_name}?api-version=7.4"
    resp = httpx.get(url, headers={"Authorization": f"Bearer {token}"}, timeout=10.0)
    resp.raise_for_status()
    value = resp.json().get("value")
    if not isinstance(value, str) or not value:
        raise OboExchangeError("Key Vault secret was empty")
    return value


def _authority_from_issuer(issuer: str) -> str:
    if issuer.endswith("/v2.0"):
        return issuer[:-5]
    return issuer


def exchange_for_tools_token(
    identity: MemberIdentity,
    cfg: config.Config | None = None,
    *,
    assertion_provider: Callable[[], str] = _default_assertion,
    app_factory: Callable[..., Any] = msal.ConfidentialClientApplication,
) -> str:
    """Exchange ``identity.member_token`` via Entra OBO for an ``api://az-payer-tools`` token."""
    loaded = cfg or config.load()
    if not identity.is_authenticated:
        raise OboExchangeError("cannot exchange token for anonymous identity")
    if not loaded.agent_client_id:
        raise OboExchangeError("AGENT_CLIENT_ID is not configured")

    try:
        if loaded.obo_key_vault_uri:
            client_credential: Any = _fetch_vault_secret(
                loaded.obo_key_vault_uri, loaded.obo_secret_name
            )
            client_assertion = ""
        else:
            client_assertion = assertion_provider()
            client_credential = {"client_assertion": client_assertion}
        cca = app_factory(
            client_id=loaded.agent_client_id,
            authority=_authority_from_issuer(loaded.issuer),
            client_credential=client_credential,
        )
        result = cca.acquire_token_on_behalf_of(
            user_assertion=identity.member_token,
            scopes=[loaded.tools_scope],
        )
    except Exception as exc:
        raise OboExchangeError(f"OBO request failed: {type(exc).__name__}") from exc

    if not isinstance(result, dict) or not result.get("access_token"):
        err = result.get("error", "unknown_error") if isinstance(result, dict) else "invalid_result"
        codes = result.get("error_codes") if isinstance(result, dict) else None
        meta: dict[str, Any] = {}
        if client_assertion:
            try:
                ac = jwt.decode(client_assertion, options={"verify_signature": False})
                meta = {k: ac.get(k) for k in ("iss", "aud", "sub", "appid", "azp", "ver")}
            except Exception:
                meta = {}
        logger.warning("OBO denied: error=%s codes=%s assertion_meta=%s", err, codes, meta)
        raise OboExchangeError(f"OBO exchange denied: {err}")
    return str(result["access_token"])
