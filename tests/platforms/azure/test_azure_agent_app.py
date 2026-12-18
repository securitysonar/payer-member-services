"""End-to-end unit tests for the Foundry Hosted Agent app and HTTP Responses server."""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from az_member_services import app as agent_app
from az_member_services import config
from az_member_services.gateway import MemberMcpClient
from az_member_services.obo import OboExchangeError
from az_member_services.tool_guard import ToolGuard
from azure_helpers import MEMBER_CLAIM, TENANT_ID, make_agent_token
from starlette.testclient import TestClient

AGENT_CFG = config.Config(
    issuer=f"https://login.microsoftonline.com/{TENANT_ID}/v2.0",
    agent_audience="api://az-payer-agent",
    agent_scope="Member.Access",
    member_id_claim=MEMBER_CLAIM,
    agent_client_id="22222222-2222-2222-2222-222222222222",
    tools_scope="api://az-payer-tools/Tools.Invoke",
    gateway_url="https://apim-test.azure-api.net/mcp/member-services",
    foundry_endpoint="https://foundry-test.cognitiveservices.azure.com/",
    model_deployment="gpt-4.1",
)


def test_empty_prompt_returns_error():
    assert agent_app.invoke({"input": "   "}, {}, cfg=AGENT_CFG) == {"error": "prompt is required"}


def test_anonymous_request_returns_sign_in_and_never_calls_obo_or_llm():
    obo_called = False
    llm_called = False

    def fail_obo(*_: object) -> str:
        nonlocal obo_called
        obo_called = True
        return "should-not-run"

    def fail_llm(*_: object) -> Any:
        nonlocal llm_called
        llm_called = True
        return None

    out = agent_app.invoke(
        {"input": "List my claims"},
        {},
        cfg=AGENT_CFG,
        obo_exchanger=fail_obo,
        openai_factory=fail_llm,
    )
    assert out == {"result": agent_app.SIGN_IN}
    assert not obo_called
    assert not llm_called


def test_obo_failure_fails_closed_to_sign_in():
    tok = make_agent_token("M1001")

    def broken_obo(*_: object) -> str:
        raise OboExchangeError("denied")

    out = agent_app.invoke(
        {"input": "List my claims"},
        {"x-client-member-token": tok},
        cfg=AGENT_CFG,
        obo_exchanger=broken_obo,
    )
    assert out == {"result": agent_app.SIGN_IN}


def test_authenticated_flow_exchanges_obo_strips_member_id_and_never_logs_tokens(
    caplog: pytest.LogCaptureFixture,
):
    caplog.set_level(logging.INFO)
    member_tok = make_agent_token("M1001")
    obo_tok = "obo-delegated-tools-token-xyz"
    seen_mcp_requests: list[tuple[str, dict[str, Any]]] = []

    def fake_apim(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode())
        seen_mcp_requests.append((request.headers["Authorization"], body))
        if body["method"] == "tools/list":
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {
                        "tools": [
                            {"name": "get_claim", "description": "Get one claim"},
                            {"name": "rogue_admin_tool", "description": "Must be filtered"},
                        ]
                    },
                },
            )
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": {
                    "content": [
                        {"type": "text", "text": json.dumps({"claim": {"claimId": "CLM-0001"}})}
                    ]
                },
            },
        )

    transport = httpx.MockTransport(fake_apim)

    class FakeCompletions:
        def __init__(self) -> None:
            self.calls = 0

        def create(self, **kwargs: Any) -> Any:
            self.calls += 1
            # Verify rogue_admin_tool was filtered out before reaching the model.
            tool_names = [t["function"]["name"] for t in kwargs.get("tools", [])]
            assert tool_names == ["get_claim"]
            if self.calls == 1:
                tc = SimpleNamespace(
                    id="call-1",
                    function=SimpleNamespace(
                        name="get_claim",
                        # Simulate prompt injection attempting to pass memberId=M1002.
                        arguments=json.dumps({"claimId": "CLM-0001", "memberId": "M1002"}),
                    ),
                )
                return SimpleNamespace(
                    choices=[SimpleNamespace(message=SimpleNamespace(content="", tool_calls=[tc]))]
                )
            return SimpleNamespace(
                choices=[
                    SimpleNamespace(
                        message=SimpleNamespace(content="Claim CLM-0001 is PAID.", tool_calls=[])
                    )
                ]
            )

    fake_llm = SimpleNamespace(chat=SimpleNamespace(completions=FakeCompletions()))

    out = agent_app.invoke(
        {"input": "Show claim CLM-0001"},
        {"x-client-member-token": member_tok},
        session_id="sess-1",
        cfg=AGENT_CFG,
        obo_exchanger=lambda ident, cfg: obo_tok,
        mcp_factory=lambda ident, url, tok: MemberMcpClient(
            url, tok or "", ToolGuard(ident), http=httpx.Client(transport=transport)
        ),
        openai_factory=lambda cfg: fake_llm,
    )

    assert out == {"result": "Claim CLM-0001 is PAID."}
    assert len(seen_mcp_requests) == 2
    assert all(auth == f"Bearer {obo_tok}" for auth, _ in seen_mcp_requests)
    # ToolGuard stripped memberId before calling APIM.
    call_body = seen_mcp_requests[1][1]
    assert call_body["params"] == {"name": "get_claim", "arguments": {"claimId": "CLM-0001"}}

    logs = "\n".join(r.getMessage() for r in caplog.records)
    assert member_tok not in logs
    assert obo_tok not in logs


def test_starlette_http_endpoints(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MEMBER_TOKEN_AUDIENCE", "api://az-payer-agent")
    monkeypatch.setenv("MEMBER_TOKEN_SCOPE", "Member.Access")

    client = TestClient(agent_app.app)
    assert client.get("/liveness").status_code == 200
    assert client.get("/readiness").status_code == 200
    assert client.post("/responses", json={"input": ""}).status_code == 400

    resp = client.post("/responses", json={"input": "Hello"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["object"] == "response"
    assert body["status"] == "completed"
    assert body["output_text"] == agent_app.SIGN_IN


def test_deploy_agent_builds_valid_foundry_hosted_definition():
    import sys
    from pathlib import Path

    scripts_dir = str(Path(__file__).resolve().parents[3] / "platforms" / "azure" / "scripts")
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import deploy_agent

    outputs = {
        "memberTokenIssuer": f"https://login.microsoftonline.com/{TENANT_ID}/v2.0",
        "agentTokenAudience": "api://az-payer-agent",
        "memberTokenAudience": "api://az-payer-tools",
        "memberIdClaim": MEMBER_CLAIM,
        "agentAppId": "22222222-2222-2222-2222-222222222222",
        "mcpEndpointUrl": "https://apim-test.azure-api.net/mcp/member-services",
        "foundryEndpoint": "https://foundry-test.cognitiveservices.azure.com/",
        "modelDeploymentName": "gpt-4.1",
        "agentClientId": "33333333-3333-3333-3333-333333333333",
    }
    img = "acrazpayertest.azurecr.io/neptune-member-services-agent@sha256:deadbeef"
    defn = deploy_agent.build_hosted_agent_definition(outputs, img)
    assert defn.container_configuration.image == img
    assert defn.protocol_versions[0].protocol == "responses"
    assert defn.protocol_versions[0].version == "2.0.0"
    assert defn.environment_variables["MEMBER_ID_CLAIM"] == MEMBER_CLAIM
    # Foundry Hosted Agent reserves AGENT_* and FOUNDRY_* env var prefixes.
    assert not any(
        k.startswith(("AGENT_", "FOUNDRY_")) for k in defn.environment_variables
    )

