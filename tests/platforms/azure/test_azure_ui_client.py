"""Unit tests for the zero-credential Streamlit UI Foundry client."""

from __future__ import annotations

import json
from pathlib import Path

import az_client as ui_client
import httpx
from azure_helpers import MEMBER_CLAIM, make_agent_token


def _deployment() -> ui_client.Deployment:
    return ui_client.Deployment(
        tenant_id="11111111-2222-3333-4444-555555555555",
        default_domain="contoso.example",
        ui_client_id="ui-client-id",
        agent_audience="api://az-payer-agent",
        member_id_claim=MEMBER_CLAIM,
        foundry_project_endpoint="https://foundry-test.services.ai.azure.com/api/projects/neptune",
        agent_name="neptune-member-services",
        agent_version="3",
    )


def test_load_deployment_and_session_claims(tmp_path: Path):
    out = tmp_path / "deploy-outputs.json"
    out.write_text(
        json.dumps(
            {
                "tenantId": "tid-1",
                "defaultDomain": "contoso.example",
                "uiAppId": "ui-1",
                "agentTokenAudience": "api://az-payer-agent",
                "memberIdClaim": MEMBER_CLAIM,
                "foundryProjectEndpoint": "https://f.services.ai.azure.com/api/projects/p",
                "agentName": "neptune-member-services",
                "agentVersion": "2",
            }
        ),
        encoding="utf-8",
    )
    dep = ui_client.load_deployment(out)
    assert dep.agent_scope == "api://az-payer-agent/Member.Access"
    assert dep.responses_url.startswith(
        "https://f.services.ai.azure.com/api/projects/p/agents/neptune-member-services/endpoint/protocols/openai/responses"
    )

    tok = make_agent_token("M1001")
    sess = ui_client.Session(username="test-member-a", foundry_token="ftok", member_token=tok)
    assert sess.claims()[MEMBER_CLAIM] == "M1001"
    assert "ftok" not in repr(sess)
    assert tok not in repr(sess)


def test_ask_sends_foundry_bearer_and_x_client_member_token():
    dep = _deployment()
    tok_a = make_agent_token("M1001")
    tok_b = make_agent_token("M1002")
    sess = ui_client.Session(
        username="test-member-a", foundry_token="foundry-tok", member_token=tok_a
    )
    captured: list[tuple[dict[str, str], dict[str, object]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append((dict(request.headers), json.loads(request.content.decode())))
        return httpx.Response(200, json={"output_text": "Here are your claims."})

    with httpx.Client(transport=httpx.MockTransport(handler)) as http:
        answer = ui_client.ask(dep, sess, "List claims", http=http)
        assert answer == "Here are your claims."
        assert captured[-1][0]["authorization"] == "Bearer foundry-tok"
        assert captured[-1][0][ui_client.MEMBER_TOKEN_HEADER] == tok_a
        assert captured[-1][1]["agent_reference"] == {
            "name": "neptune-member-services",
            "version": "3",
            "type": "agent_reference",
        }

        # Swap token override
        ui_client.ask(dep, sess, "List claims", member_token=tok_b, http=http)
        assert captured[-1][0][ui_client.MEMBER_TOKEN_HEADER] == tok_b

        # Omit token mode
        ui_client.ask(dep, sess, "List claims", omit_member_token=True, http=http)
        assert ui_client.MEMBER_TOKEN_HEADER not in captured[-1][0]
