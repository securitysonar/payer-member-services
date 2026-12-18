"""Pytest fixtures scoped strictly to Azure platform tests (no env leak to AWS)."""

from __future__ import annotations

import pytest
from azure_helpers import AZURE_ENV, FakeJwksClient


@pytest.fixture(autouse=True)
def azure_env_and_jwks(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in AZURE_ENV.items():
        monkeypatch.setenv(key, value)

    from az_member_services import identity
    from shared import member_token

    monkeypatch.setattr(member_token, "jwks_client", lambda: FakeJwksClient())
    monkeypatch.setattr(identity, "jwks_client", lambda: FakeJwksClient())
