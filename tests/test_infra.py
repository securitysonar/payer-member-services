"""Synth checks for the CDK stack."""

import json

import aws_cdk as cdk
from aws_cdk import RemovalPolicy, aws_dynamodb, aws_logs
from aws_cdk.assertions import Template
from member_services_infra.stack import MemberServicesStack


def _template(extra=None) -> dict:
    # Skip asset bundling in unit tests; CI synth bundles for real.
    app = cdk.App(context={"aws:cdk:bundling-stacks": []})
    stack = MemberServicesStack(app, "Test")
    if extra:
        extra(stack)
    return Template.from_stack(stack).to_json()


def _retained(template: dict) -> list[str]:
    return [
        name
        for name, res in template.get("Resources", {}).items()
        if res.get("DeletionPolicy", "Delete") != "Delete"
        or res.get("UpdateReplacePolicy", "Delete") != "Delete"
    ]


def test_stack_synthesizes() -> None:
    _template()


def test_aspect_overrides_retaining_defaults() -> None:
    def add_retaining_resources(stack) -> None:
        aws_dynamodb.Table(
            stack,
            "Probe",
            partition_key=aws_dynamodb.Attribute(
                name="pk", type=aws_dynamodb.AttributeType.STRING
            ),
            removal_policy=RemovalPolicy.RETAIN,
        )
        aws_logs.LogGroup(stack, "ProbeLogs")

    assert _retained(_template(add_retaining_resources)) == []


# --- M1: data and backend -------------------------------------------------


def _full() -> dict:
    return _template()


def _resources(template: dict, rtype: str) -> dict:
    return {k: v for k, v in template["Resources"].items() if v["Type"] == rtype}


def test_full_stack_retains_nothing() -> None:
    assert _retained(_full()) == []


def test_four_tables_on_demand() -> None:
    tables = _resources(_full(), "AWS::DynamoDB::GlobalTable")
    assert len(tables) == 4
    assert all(t["Properties"]["BillingMode"] == "PAY_PER_REQUEST" for t in tables.values())


def test_every_function_has_a_stack_owned_log_group() -> None:
    t = _full()
    groups = set(_resources(t, "AWS::Logs::LogGroup"))
    for fn in _resources(t, "AWS::Lambda::Function").values():
        logging = fn["Properties"].get("LoggingConfig", {})
        ref = logging.get("LogGroup", {}).get("Ref")
        handler = fn["Properties"].get("Handler")
        assert ref in groups, f"function without a stack log group: {handler}"


def _actions_by_handler(t: dict) -> dict[str, set[str]]:
    roles = {}
    for fn in _resources(t, "AWS::Lambda::Function").values():
        role = fn["Properties"]["Role"]["Fn::GetAtt"][0]
        roles[role] = fn["Properties"]["Handler"]
    actions: dict[str, set[str]] = {h: set() for h in roles.values()}
    for pol in _resources(t, "AWS::IAM::Policy").values():
        for role in pol["Properties"]["Roles"]:
            handler = roles.get(role["Ref"])
            if handler is None:
                continue
            for st in pol["Properties"]["PolicyDocument"]["Statement"]:
                a = st["Action"]
                actions[handler] |= set(a if isinstance(a, list) else [a])
    return actions


def test_backend_functions_get_least_privilege() -> None:
    actions = _actions_by_handler(_full())
    writes = {"dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem",
              "dynamodb:BatchWriteItem"}
    assert not actions["claims.handler"] & writes
    assert not actions["benefits.handler"] & writes
    assert actions["appeals.handler"] & writes == {"dynamodb:PutItem"}


def test_seed_loads_all_synthetic_members() -> None:
    t = _full()
    seeds = _resources(t, "Custom::AWS")
    assert len(seeds) == 1
    create = json.dumps(next(iter(seeds.values()))["Properties"]["Create"])
    for member in ("M1001", "M1002", "M1003"):
        assert member in create


# --- M2: identity and gateway ---------------------------------------------


def _one(t: dict, rtype: str) -> dict:
    found = _resources(t, rtype)
    assert len(found) == 1, f"{rtype}: {len(found)}"
    return next(iter(found.values()))["Properties"]


def test_member_id_is_set_only_by_an_administrator() -> None:
    t = _full()
    pool = _one(t, "AWS::Cognito::UserPool")
    assert pool["AdminCreateUserConfig"]["AllowAdminCreateUserOnly"] is True
    attr = next(a for a in pool["Schema"] if a["Name"] == "member_id")
    assert attr["Mutable"] is False
    client = _one(t, "AWS::Cognito::UserPoolClient")
    assert client["WriteAttributes"]
    assert "custom:member_id" not in client["WriteAttributes"]
    assert "GenerateSecret" not in client or client["GenerateSecret"] is False


def test_gateway_authenticates_member_id_tokens_and_enforces_policy() -> None:
    t = _full()
    gw = _one(t, "AWS::BedrockAgentCore::Gateway")
    assert gw["AuthorizerType"] == "CUSTOM_JWT"
    jwt_cfg = gw["AuthorizerConfiguration"]["CustomJWTAuthorizer"]
    assert jwt_cfg["AllowedAudience"] == [{"Ref": next(iter(_resources(
        t, "AWS::Cognito::UserPoolClient")))}]
    assert gw["PolicyEngineConfiguration"]["Mode"] == "ENFORCE"
    (interceptor,) = gw["InterceptorConfigurations"]
    assert interceptor["InterceptionPoints"] == ["REQUEST"]
    assert interceptor["InputConfiguration"]["PassRequestHeaders"] is True


def test_targets_receive_only_the_member_token_header() -> None:
    targets = _resources(_full(), "AWS::BedrockAgentCore::GatewayTarget")
    assert {t["Properties"]["Name"] for t in targets.values()} == {"claims", "benefits", "appeals"}
    for target in targets.values():
        p = target["Properties"]
        assert p["MetadataConfiguration"]["AllowedRequestHeaders"] == ["x-member-token"]
        (cred,) = p["CredentialProviderConfigurations"]
        assert cred["CredentialProviderType"] == "GATEWAY_IAM_ROLE"


def test_cedar_policies_permit_only_signed_in_members() -> None:
    policies = _resources(_full(), "AWS::BedrockAgentCore::Policy")
    assert len(policies) == 2
    for policy in policies.values():
        p = policy["Properties"]
        assert p["ValidationMode"] == "FAIL_ON_ANY_FINDINGS"
        statement = json.dumps(p["Definition"]["Cedar"]["Statement"])
        assert "permit(principal is AgentCore::OAuthUser" in statement
        assert 'principal.hasTag(\\"custom:member_id\\")' in statement


def test_gateway_role_can_only_invoke_its_functions_and_ask_the_engine() -> None:
    t = _full()
    roles = _resources(t, "AWS::IAM::Role")
    gw_role = next(
        k for k, r in roles.items()
        if r["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]["Principal"].get("Service")
        == "bedrock-agentcore.amazonaws.com"
    )
    trust = roles[gw_role]["Properties"]["AssumeRolePolicyDocument"]["Statement"][0]["Condition"]
    assert "aws:SourceAccount" in trust["StringEquals"]
    assert "aws:SourceArn" in trust["ArnLike"]
    actions = set()
    for pol in _resources(t, "AWS::IAM::Policy").values():
        if {"Ref": gw_role} in pol["Properties"]["Roles"]:
            for st in pol["Properties"]["PolicyDocument"]["Statement"]:
                a = st["Action"]
                actions |= set(a if isinstance(a, list) else [a])
    assert actions == {
        "lambda:InvokeFunction",
        "bedrock-agentcore:GetPolicyEngine",
        "bedrock-agentcore:AuthorizeAction",
        "bedrock-agentcore:PartiallyAuthorizeActions",
    }


def test_backend_functions_verify_tokens_from_this_pool() -> None:
    t = _full()
    for fn in _resources(t, "AWS::Lambda::Function").values():
        p = fn["Properties"]
        if p.get("Handler") in {"claims.handler", "benefits.handler", "appeals.handler"}:
            env = p["Environment"]["Variables"]
            assert "MEMBER_TOKEN_ISSUER" in env and "MEMBER_TOKEN_AUDIENCE" in env


def test_every_gateway_tool_is_served_by_its_function() -> None:
    """Tool names in the Gateway schema must match what each handler routes."""
    import importlib
    from types import SimpleNamespace

    from conftest import make_token
    from member_services_infra.gateway import TOOLS

    for target, tools in TOOLS.items():
        module = importlib.import_module(target)
        for tool, *_ in tools:
            custom = {
                "bedrockAgentCoreToolName": f"{target}___{tool}",
                "bedrockAgentCoreAwsRequestId": "r",
                "bedrockAgentCorePropagatedHeaders": {"x-member-token": make_token("M1001")},
            }
            context = SimpleNamespace(client_context=SimpleNamespace(custom=custom))
            for table_attr in ("claims_table", "members_table", "plans_table", "appeals_table"):
                if hasattr(module, table_attr):
                    setattr(module, table_attr, _EmptyTable())
            response = module.handler({"claimId": "X", "reason": "r"}, context)
            assert response.get("error") != "Unknown tool", f"{target}___{tool}"


class _EmptyTable:
    def get_item(self, Key):
        return {}

    def query(self, KeyConditionExpression):
        return {"Items": []}


# --- M3: agent runtime ----------------------------------------------------


def test_runtime_takes_access_tokens_and_passes_the_id_token_header() -> None:
    t = _full()
    rt = _one(t, "AWS::BedrockAgentCore::Runtime")
    client = next(iter(_resources(t, "AWS::Cognito::UserPoolClient")))
    jwt_cfg = rt["AuthorizerConfiguration"]["CustomJWTAuthorizer"]
    assert jwt_cfg["AllowedClients"] == [{"Ref": client}]
    assert rt["RequestHeaderConfiguration"]["RequestHeaderAllowlist"] == [
        "Authorization",
        "X-Amzn-Bedrock-AgentCore-Runtime-Custom-Id-Token",
    ]
    code = rt["AgentRuntimeArtifact"]["CodeConfiguration"]
    assert code["Runtime"] == "PYTHON_3_13" and code["EntryPoint"] == ["main.py"]
    env = rt["EnvironmentVariables"]
    assert {"MEMBER_TOKEN_ISSUER", "MEMBER_TOKEN_AUDIENCE", "GATEWAY_URL", "MODEL_ID"} <= set(env)


def _role_statements(t: dict, role_id: str) -> list[dict]:
    out = []
    for pol in _resources(t, "AWS::IAM::Policy").values():
        if {"Ref": role_id} in pol["Properties"]["Roles"]:
            out += pol["Properties"]["PolicyDocument"]["Statement"]
    return out


def test_agent_role_has_no_gateway_access_and_one_model() -> None:
    t = _full()
    rt = _one(t, "AWS::BedrockAgentCore::Runtime")
    role_id = rt["RoleArn"]["Fn::GetAtt"][0]
    allowed, denied = set(), set()
    model_resources = []
    for st in _role_statements(t, role_id):
        actions = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
        (allowed if st["Effect"] == "Allow" else denied).update(actions)
        if "bedrock:InvokeModel" in actions:
            model_resources = st["Resource"]
    assert not {a for a in allowed if "Gateway" in a or a.endswith(":*") or a == "*"}
    assert "bedrock-agentcore:InvokeGateway" not in allowed
    assert {"bedrock-agentcore:GetWorkloadAccessTokenForUserId",
            "bedrock-agentcore:InvokeAgentRuntimeForUser"} <= denied
    assert len(model_resources) == 4
    from member_services_infra.agent import MODEL_ID

    assert all(MODEL_ID.split(".", 1)[1] in json.dumps(r) for r in model_resources)
