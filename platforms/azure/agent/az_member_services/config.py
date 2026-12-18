"""Runtime configuration loaded from environment variables set on the Hosted Agent."""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    issuer: str
    agent_audience: str
    agent_scope: str
    member_id_claim: str
    agent_client_id: str
    tools_scope: str
    gateway_url: str
    foundry_endpoint: str
    model_deployment: str
    jwks_uri: str = ""
    openai_api_version: str = "2024-10-21"
    obo_key_vault_uri: str = ""
    obo_secret_name: str = "obo-client-secret"  # noqa: S105 (Key Vault secret name)


def load() -> Config:
    return Config(
        issuer=os.environ["MEMBER_TOKEN_ISSUER"].rstrip("/"),
        agent_audience=os.environ.get("MEMBER_TOKEN_AUDIENCE", "api://az-payer-agent"),
        agent_scope=os.environ.get("MEMBER_TOKEN_SCOPE", "Member.Access"),
        member_id_claim=os.environ["MEMBER_ID_CLAIM"],
        agent_client_id=os.environ.get("NEPTUNE_OBO_CLIENT_ID", ""),
        tools_scope=os.environ.get("TOOLS_SCOPE", "api://az-payer-tools/Tools.Invoke"),
        gateway_url=os.environ.get("GATEWAY_URL", ""),
        foundry_endpoint=os.environ.get("NEPTUNE_MODEL_ENDPOINT", ""),
        model_deployment=os.environ.get("MODEL_DEPLOYMENT", "gpt-4.1"),
        jwks_uri=os.environ.get("MEMBER_TOKEN_JWKS_URI", "").strip(),
        openai_api_version=os.environ.get("OPENAI_API_VERSION", "2024-10-21"),
        obo_key_vault_uri=os.environ.get("OBO_KEY_VAULT_URI", "").strip(),
        obo_secret_name=os.environ.get("OBO_SECRET_NAME", "obo-client-secret").strip(),
    )
