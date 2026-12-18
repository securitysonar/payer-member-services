"""Pytest fixtures scoped strictly to AWS platform tests (no env leak to Azure)."""

from __future__ import annotations

import pytest
from aws_helpers import AWS_ENV, FakeJwksClient


@pytest.fixture(autouse=True)
def aws_env_and_jwks(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in AWS_ENV.items():
        monkeypatch.setenv(key, value)

    import member_token
    from member_services import identity

    monkeypatch.setattr(member_token, "jwks_client", lambda: FakeJwksClient())
    monkeypatch.setattr(identity, "jwks_client", lambda: FakeJwksClient())
