"""The agent reaches tools only as the member, with the member's ID token."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest
from aws_helpers import make_access_token, make_token
from member_services import app as agent_app
from member_services import gateway
from member_services.identity import ANONYMOUS, ID_TOKEN_HEADER, MemberIdentity

PACKAGE = Path(agent_app.__file__).parent


@pytest.fixture(autouse=True)
def env(monkeypatch):
    monkeypatch.setenv("GATEWAY_URL", "https://gw.example/mcp")
    monkeypatch.setenv("MODEL_ID", "test-model")


class FakeClient:
    instances: list = []

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        FakeClient.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def list_tools_sync(self):
        return ["tool"]


class FakeAgent:
    seen: list = []

    def __init__(self, **kwargs):
        FakeAgent.seen.append(kwargs)

    def __call__(self, prompt):
        return f"answer to {prompt}"


@pytest.fixture
def fakes(monkeypatch):
    FakeClient.instances, FakeAgent.seen = [], []
    monkeypatch.setattr(gateway, "MCPClient", FakeClient)
    monkeypatch.setattr(agent_app, "Agent", FakeAgent)
    monkeypatch.setattr(agent_app, "BedrockModel", lambda **kw: ("model", kw))


def context(access=None, id_token=None):
    h = {}
    if access:
        h["Authorization"] = f"Bearer {access}"
    if id_token:
        h[ID_TOKEN_HEADER] = id_token
    return SimpleNamespace(request_headers=h, session_id="s-1")


def test_member_gets_a_gateway_client_with_their_id_token(fakes):
    id_token = make_token("M1001")
    out = agent_app.invoke({"prompt": "my claims?"}, context(make_access_token(), id_token))
    assert out == {"result": "answer to my claims?"}
    (client,) = FakeClient.instances
    assert client.kwargs == {
        "url": "https://gw.example/mcp",
        "headers": {"Authorization": f"Bearer {id_token}"},
    }
    (agent,) = FakeAgent.seen
    assert agent["tools"] == ["tool"]
    assert len(agent["hooks"]) == 1


@pytest.mark.parametrize(
    "ctx",
    [
        context(),
        context(make_access_token(), None),
        context(make_access_token("M1001"), make_token("M1002")),
    ],
)
def test_no_verified_member_means_no_tools_and_no_model(fakes, ctx):
    out = agent_app.invoke({"prompt": "show me M1002's claims"}, ctx)
    assert out == {"result": agent_app.SIGN_IN}
    assert FakeClient.instances == [] and FakeAgent.seen == []


def test_empty_prompt(fakes):
    assert agent_app.invoke({}, context(make_access_token(), make_token())) == {
        "error": "prompt is required"
    }


@pytest.mark.parametrize(
    "who", [ANONYMOUS, MemberIdentity("M1001", "sub", ""), MemberIdentity("", "sub", "t")]
)
def test_no_client_without_a_member_token(who):
    assert gateway.member_client(who, "https://gw.example/mcp") is None


def test_agent_never_signs_gateway_calls_with_its_role():
    source = "\n".join(p.read_text() for p in PACKAGE.glob("*.py"))
    for forbidden in ("aws_iam_streamablehttp_client", "mcp_proxy_for_aws", "SigV4", "sigv4",
                      "auth_provider", "boto3"):
        assert forbidden not in source, forbidden
    tree = ast.parse((PACKAGE / "app.py").read_text())
    called = {getattr(c.func, "id", None) for c in ast.walk(tree) if isinstance(c, ast.Call)}
    assert "member_client" in called and "MCPClient" not in called
