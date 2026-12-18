"""MCP client to APIM AI Gateway using the member's delegated OBO token (SSC-07).

The agent calls APIM strictly with the member's OBO token (``api://az-payer-tools``),
never with its own Managed Identity, and gates every ``call_tool`` through ``ToolGuard``
before sending any request over the network. No authenticated member → no client.
"""

from __future__ import annotations

import json
from typing import Any

import httpx

from az_member_services.identity import MemberIdentity
from az_member_services.tool_guard import ToolGuard


class MemberMcpClient:
    """Streamable HTTP JSON-RPC MCP client guarded by ``ToolGuard``."""

    def __init__(
        self,
        gateway_url: str,
        obo_token: str,
        guard: ToolGuard,
        *,
        http: httpx.Client | None = None,
    ) -> None:
        self._gateway_url = gateway_url
        self._obo_token = obo_token
        self._guard = guard
        self._owns_http = http is None
        self._http = http or httpx.Client(timeout=30.0)
        self._req_id = 0

    def __enter__(self) -> MemberMcpClient:
        return self

    def __exit__(self, *_: object) -> None:
        if self._owns_http:
            self._http.close()

    def _rpc(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self._req_id += 1
        resp = self._http.post(
            self._gateway_url,
            json={
                "jsonrpc": "2.0",
                "id": self._req_id,
                "method": method,
                "params": params or {},
            },
            headers={
                "Authorization": f"Bearer {self._obo_token}",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
        )
        if resp.status_code >= 400:
            return {"error": f"Gateway returned HTTP {resp.status_code}"}
        raw = resp.text.strip()
        if raw.startswith("event:") or raw.startswith("data:"):
            data_line = next(
                (ln[5:].strip() for ln in raw.splitlines() if ln.startswith("data:")),
                "{}",
            )
            return json.loads(data_line)
        return resp.json() if raw else {}

    def list_tools(self) -> list[dict[str, Any]]:
        msg = self._rpc("tools/list")
        return list(msg.get("result", {}).get("tools", []))

    def call_tool(self, tool_name: str, arguments: Any) -> str:
        decision = self._guard.check(tool_name, arguments)
        if not decision.allowed:
            return json.dumps({"error": decision.reason})
        msg = self._rpc(
            "tools/call",
            {"name": tool_name, "arguments": decision.sanitized_args},
        )
        if "error" in msg:
            return json.dumps({"error": msg["error"]})
        content = msg.get("result", {}).get("content", [])
        if content and isinstance(content[0].get("text"), str):
            return content[0]["text"]
        return json.dumps(msg)


def member_client(
    identity: MemberIdentity,
    gateway_url: str,
    obo_token: str | None,
    *,
    http: httpx.Client | None = None,
) -> MemberMcpClient | None:
    if not identity.is_authenticated or not gateway_url or not obo_token:
        return None
    return MemberMcpClient(gateway_url, obo_token, ToolGuard(identity), http=http)
