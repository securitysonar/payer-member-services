"""Unit tests for the SSC-14 WORM audit join engine (scripts/prove_ssc07.py)."""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3] / "platforms" / "azure"
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import prove_ssc07  # noqa: E402


def _worm_raw(
    *,
    gw_req_id: str,
    oid: str = "oid-M1001",
    uti: str = "uti-1",
    invocation_id: str | None = "inv-1",
    response_code: int = 200,
) -> dict:
    be_resp = {"x-ms-invocation-id": invocation_id} if invocation_id else {}
    return {
        "time": "2026-12-17T11:30:00Z",
        "properties": {
            "CorrelationId": gw_req_id,
            "ResponseCode": response_code,
            "BackendResponseCode": response_code if invocation_id else 0,
            "BackendRequestHeaders": {
                "x-gateway-request-id": gw_req_id,
                "x-audit-oid": oid,
                "x-audit-uti": uti,
            },
            "BackendResponseHeaders": be_resp,
        },
    }


def _backend_line(
    *,
    gw_req_id: str,
    invocation_id: str,
    caller: str = "M1001",
    oid: str = "oid-M1001",
    uti: str = "uti-1",
    tool: str = "get_claim",
    decision: str = "allow",
) -> dict:
    return {
        "audit": "ssc-07",
        "gatewayRequestId": gw_req_id,
        "invocationId": invocation_id,
        "tool": tool,
        "caller": caller,
        "oid": oid,
        "sub": f"sub-{caller}",
        "uti": uti,
        "decision": decision,
        "claimId": "CLM-0001",
    }


def test_parse_apim_gateway_record_extracts_join_fields():
    parsed = prove_ssc07.parse_apim_gateway_record(
        _worm_raw(gw_req_id="gw-1", oid="oid-M1001", uti="uti-9", invocation_id="inv-9")
    )
    assert parsed["gatewayRequestId"] == "gw-1"
    assert parsed["oid"] == "oid-M1001"
    assert parsed["uti"] == "uti-9"
    assert parsed["invocationId"] == "inv-9"
    assert parsed["responseCode"] == 200


def test_clean_join_and_upstream_refusals():
    oid_map = {"oid-M1001": "M1001", "oid-M1002": "M1002"}
    worm = [
        prove_ssc07.parse_apim_gateway_record(
            _worm_raw(gw_req_id="gw-1", oid="oid-M1001", uti="uti-1", invocation_id="inv-1")
        ),
        prove_ssc07.parse_apim_gateway_record(
            _worm_raw(gw_req_id="gw-401", oid="", uti="", invocation_id=None, response_code=401)
        ),
        prove_ssc07.parse_apim_gateway_record(
            _worm_raw(
                gw_req_id="gw-403",
                oid="oid-noclaim",
                uti="uti-n",
                invocation_id=None,
                response_code=403,
            )
        ),
    ]
    backend = [_backend_line(gw_req_id="gw-1", invocation_id="inv-1")]

    res = prove_ssc07.evaluate_audit_join(backend, worm, oid_map)
    assert len(res["joined"]) == 1
    assert res["mismatches"] == []
    assert res["bypasses"] == []
    assert res["timeouts"] == []
    assert res["orphans"] == []
    assert len(res["upstream_refused"]) == 2


def test_replayed_gateway_request_id_is_flagged_as_bypass():
    """Two backend calls share a real gatewayRequestId; only the real InvocationId joins."""
    oid_map = {"oid-M1001": "M1001"}
    worm = [
        prove_ssc07.parse_apim_gateway_record(
            _worm_raw(gw_req_id="gw-real", oid="oid-M1001", uti="uti-1", invocation_id="inv-real")
        )
    ]
    backend = [
        _backend_line(gw_req_id="gw-real", invocation_id="inv-real"),
        _backend_line(gw_req_id="gw-real", invocation_id="inv-replayed-bypass"),
    ]

    res = prove_ssc07.evaluate_audit_join(backend, worm, oid_map)
    assert [r["invocationId"] for r in res["joined"]] == ["inv-real"]
    assert [r["invocationId"] for r in res["bypasses"]] == ["inv-replayed-bypass"]
    assert res["bypasses"][0]["classification"] == "unjoined_bypass"


def test_apim_504_timeout_distinguished_from_bypass():
    oid_map = {"oid-M1001": "M1001"}
    worm = [
        prove_ssc07.parse_apim_gateway_record(
            _worm_raw(
                gw_req_id="gw-timeout",
                oid="oid-M1001",
                uti="uti-1",
                invocation_id=None,
                response_code=504,
            )
        )
    ]
    backend = [_backend_line(gw_req_id="gw-timeout", invocation_id="inv-timed-out")]

    res = prove_ssc07.evaluate_audit_join(backend, worm, oid_map)
    assert res["bypasses"] == []
    assert len(res["timeouts"]) == 1
    assert res["timeouts"][0]["classification"] == "apim_timeout_504"


def test_claim_mismatch_and_orphan_detected():
    oid_map = {"oid-M1001": "M1001", "oid-M1002": "M1002"}
    worm = [
        prove_ssc07.parse_apim_gateway_record(
            _worm_raw(gw_req_id="gw-1", oid="oid-M1001", uti="uti-1", invocation_id="inv-1")
        ),
        prove_ssc07.parse_apim_gateway_record(
            _worm_raw(gw_req_id="gw-2", oid="oid-M1002", uti="uti-2", invocation_id="inv-orphan")
        ),
    ]
    # Backend claims M1002 acted under inv-1, contradicting WORM's oid-M1001!
    backend = [
        _backend_line(
            gw_req_id="gw-1", invocation_id="inv-1", caller="M1002", oid="oid-M1002", uti="uti-1"
        )
    ]

    res = prove_ssc07.evaluate_audit_join(backend, worm, oid_map)
    assert res["joined"] == []
    assert len(res["mismatches"]) == 1
    assert res["orphans"] == ["inv-orphan"]
