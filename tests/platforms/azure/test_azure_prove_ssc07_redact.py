# ruff: noqa: E501
"""The Azure SSC-07 proof must redact subscription and tenant IDs before writing evidence."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "platforms" / "azure" / "scripts"))

SUB = "aaaaaaaa-1111-2222-3333-444444444444"
TENANT = "bbbbbbbb-1111-2222-3333-444444444444"


def test_ssc07_proof_redacts_subscription_and_tenant() -> None:
    pytest.importorskip("msal")
    pytest.importorskip("azure.identity")
    import prove_ssc07

    text = json.dumps({"id": f"/subscriptions/{SUB}/resourceGroups/rg", "issuer": f"https://login.microsoftonline.com/{TENANT}/v2.0"})
    out = prove_ssc07.redact(text, TENANT)
    assert SUB not in out and TENANT not in out
    assert prove_ssc07.SUB_PLACEHOLDER in out and prove_ssc07.TENANT_PLACEHOLDER in out
