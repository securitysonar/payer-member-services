"""The UI client sends the member's two tokens the way a real client would."""

import json

import client
from aws_helpers import make_access_token, make_token


def test_deployment_from_outputs(tmp_path):
    arn = "arn:aws:bedrock-agentcore:us-east-2:111111111111:runtime/payer_member_services-x"
    f = tmp_path / "out.json"
    f.write_text(json.dumps({"PayerMemberServices": {"RuntimeArn": arn, "AppClientId": "c"}}))
    dep = client.load_deployment(f)
    assert dep.region == "us-east-2" and dep.client_id == "c"
    assert dep.invoke_url.startswith("https://bedrock-agentcore.us-east-2.amazonaws.com/runtimes/arn%3A")


def test_ask_sends_access_bearer_and_id_header(monkeypatch):
    sent = {}

    def fake_post(url, body, headers, timeout):
        sent.update(url=url, body=body, headers=headers)
        return 200, {"result": "ok"}

    monkeypatch.setattr(client, "_post", fake_post)
    dep = client.Deployment("us-east-2", "c", "arn:aws:bedrock-agentcore:us-east-2:1:runtime/r")
    session = client.Session("a", make_access_token(), make_token())
    assert client.ask(dep, session, "hi") == "ok"
    assert sent["headers"]["Authorization"] == f"Bearer {session.access_token}"
    assert sent["headers"][client.ID_TOKEN_HEADER] == session.id_token
    assert "X-Amz-Security-Token" not in sent["headers"]


def test_tokens_not_in_session_repr():
    session = client.Session("a", make_access_token(), make_token())
    assert session.id_token not in repr(session) and session.access_token not in repr(session)
    assert session.claims()["custom:member_id"] == "M1001"
