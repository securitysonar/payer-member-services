"""Platform-agnostic tamper-evident audit join engine (SSC-14).

Joins backend ``ssc-07`` execution records to an authoritative, agent-unwritable
gateway log (AWS CloudTrail, Azure WORM APIM GatewayLogs, GCP Cloud Audit Logs,
OCI Audit, or ONUG WORM gateway log) strictly on the platform-assigned backend
execution ID (``invocationId`` / ``lambdaRequestId``), never solely on a forgeable
gateway request ID.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


def _execution_id(record: Mapping[str, Any]) -> str | None:
    val = record.get("executionId") or record.get("invocationId") or record.get("lambdaRequestId")
    return str(val).strip() if val else None


def _gateway_req_id(record: Mapping[str, Any]) -> str | None:
    val = record.get("gatewayRequestId") or record.get("requestId") or record.get("requestID")
    return str(val).strip() if val else None


def _subject(record: Mapping[str, Any]) -> str:
    val = record.get("subject") or record.get("oid") or record.get("sub")
    return str(val).strip() if val else ""


def _token_id(record: Mapping[str, Any]) -> str:
    val = record.get("tokenId") or record.get("uti") or record.get("jti")
    return str(val).strip() if val else ""


def evaluate_audit_join(
    backend_lines: list[dict[str, Any]],
    gateway_records: list[dict[str, Any]],
    subject_to_member: Mapping[str, str | None],
) -> dict[str, Any]:
    """Join backend lines to independent gateway records on platform-assigned execution ID."""
    by_exec: dict[str, dict[str, Any]] = {}
    timeout_gw_ids: set[str] = set()
    upstream_refused: list[dict[str, Any]] = []

    for rec in gateway_records:
        exec_ids: list[str] = []
        single = _execution_id(rec)
        if single:
            exec_ids.append(single)
        for ds in rec.get("downstreamRequestIds") or []:
            if ds:
                exec_ids.append(str(ds))

        if exec_ids:
            for eid in exec_ids:
                by_exec[eid] = rec
        elif rec.get("responseCode") == 504:
            gw_id = _gateway_req_id(rec)
            if gw_id:
                timeout_gw_ids.add(gw_id)
        elif rec.get("responseCode") in (401, 403) or rec.get("errorCode") or rec.get("rpcError"):
            upstream_refused.append(rec)

    rows: list[dict[str, Any]] = []
    joined: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    timeouts: list[dict[str, Any]] = []
    bypasses: list[dict[str, Any]] = []

    for line in backend_lines:
        eid = _execution_id(line)
        gw_id = _gateway_req_id(line)
        subj = _subject(line)
        tok_id = _token_id(line)
        rec = by_exec.get(eid) if eid else None

        row: dict[str, Any] = {
            "gatewayRequestId": gw_id,
            "executionId": eid,
            "tool": line.get("tool"),
            "backend_caller": line.get("caller"),
            "backend_decision": line.get("decision"),
            "record": line.get("claimId") or line.get("appealId") or line.get("planId"),
            "backend_subject": subj,
            "backend_token_id": tok_id,
            "joined": bool(rec),
        }
        if rec:
            rec_subj = _subject(rec)
            expected_member = subject_to_member.get(rec_subj)
            row.update(
                gateway_request_id=_gateway_req_id(rec),
                gateway_subject=rec_subj,
                gateway_token_id=_token_id(rec),
                gateway_member=expected_member,
            )
            ok = (
                _gateway_req_id(rec) == gw_id
                and rec_subj == subj
                and _token_id(rec) == tok_id
                and (not line.get("caller") or expected_member == line.get("caller"))
            )
            if ok:
                joined.append(row)
            else:
                mismatches.append(row)
        elif gw_id and gw_id in timeout_gw_ids:
            row["classification"] = "gateway_timeout_504"
            timeouts.append(row)
        else:
            row["classification"] = "unjoined_bypass"
            bypasses.append(row)
        rows.append(row)

    seen_backend = {_execution_id(x) for x in backend_lines if _execution_id(x)}
    orphans = sorted(set(by_exec) - seen_backend)

    return {
        "rows": rows,
        "joined": joined,
        "mismatches": mismatches,
        "timeouts": timeouts,
        "bypasses": bypasses,
        "orphans": orphans,
        "upstream_refused": upstream_refused,
    }
