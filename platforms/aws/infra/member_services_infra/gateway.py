"""AgentCore Gateway: authenticates the member, not the agent (SSC-07).

- Inbound auth is CUSTOM_JWT on the user pool's ID tokens (audience = the app
  client). The authorizer type can't be changed after creation.
- A REQUEST interceptor copies the verified ID token into ``x-member-token``,
  overwriting any caller value. Targets allowlist only that header.
- The policy engine runs in ENFORCE mode: only the tools below, and only for a
  user whose token carries ``custom:member_id``. Anything else is denied.
- Each tool is a Lambda target called with the Gateway's own role. The
  backend verifies the token again and enforces ownership.
"""

from pathlib import Path

from aws_cdk import Aws, Duration
from aws_cdk import aws_bedrockagentcore as agentcore
from aws_cdk import aws_iam as iam
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from constructs import Construct

from member_services_infra.identity import Identity

INTERCEPTOR_DIR = Path(__file__).resolve().parents[2] / "backend" / "interceptor"
TOKEN_HEADER = "x-member-token"  # noqa: S105 (header name, not a secret)
MEMBER_TAG = '"custom:member_id"'
NAME = "payer-member-services"

_STR = {"type": "string"}

# target -> [(tool, description, input properties, required)]
TOOLS: dict[str, list[tuple[str, str, dict, list[str]]]] = {
    "claims": [
        (
            "list_claims",
            "List the signed-in member's claims: claim ID, service date, provider, status "
            "and what the member owes. Takes no arguments; the member comes from sign-in.",
            {},
            [],
        ),
        (
            "get_claim",
            "Get the full details of one of the signed-in member's claims, including any "
            "denial reason. Claims that belong to anyone else are reported as not found.",
            {"claimId": {**_STR, "description": "The claim ID (e.g. CLM-0001)"}},
            ["claimId"],
        ),
    ],
    "benefits": [
        (
            "get_benefits",
            "Get the signed-in member's plan benefits: deductible, out-of-pocket maximum, "
            "copays and coinsurance. Takes no arguments; the plan comes from the member.",
            {},
            [],
        ),
    ],
    "appeals": [
        (
            "submit_appeal",
            "Submit an appeal on one of the signed-in member's own claims. Returns an "
            "appeal ID. Claims that belong to anyone else are reported as not found.",
            {
                "claimId": {**_STR, "description": "The claim ID (e.g. CLM-0002)"},
                "reason": {**_STR, "description": "Why the member is appealing, 1-1000 characters"},
            },
            ["claimId", "reason"],
        ),
    ],
}


def action(target: str, tool: str) -> str:
    return f'AgentCore::Action::"{target}___{tool}"'


def cedar_policies(gateway_arn: str) -> dict[str, tuple[str, str]]:
    resource = f'AgentCore::Gateway::"{gateway_arn}"'
    who = "principal is AgentCore::OAuthUser"
    reads = ", ".join(
        action(t, tool) for t in ("claims", "benefits") for tool, *_ in TOOLS[t]
    )
    member = f"principal.hasTag({MEMBER_TAG})"
    return {
        "member_reads": (
            "Claims and benefits reads for a signed-in member; the backend scopes them",
            f"permit({who}, action in [{reads}], resource == {resource}) when {{ {member} }};",
        ),
        "member_appeals": (
            "Appeals for a signed-in member; the backend checks the claim is theirs",
            f"permit({who}, action == {action('appeals', 'submit_appeal')}, "
            f"resource == {resource}) when {{ {member} }};",
        ),
    }


def _schema(props: dict, required: list[str]):
    return agentcore.CfnGatewayTarget.SchemaDefinitionProperty(
        type="object",
        properties={
            k: agentcore.CfnGatewayTarget.SchemaDefinitionProperty(**v) for k, v in props.items()
        }
        or None,
        required=required or None,
    )


class Gateway(Construct):
    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        identity: Identity,
        functions: dict[str, lambda_.IFunction],
    ) -> None:
        super().__init__(scope, construct_id)
        gateway_name = f"{NAME}-gateway"
        engine_name = f"{NAME.replace('-', '_')}_pe"
        arn_base = f"arn:aws:bedrock-agentcore:{Aws.REGION}:{Aws.ACCOUNT_ID}"

        self.interceptor = lambda_.Function(
            self,
            "Interceptor",
            description=f"Copies the verified ID token into {TOKEN_HEADER} (SSC-07)",
            runtime=lambda_.Runtime.PYTHON_3_12,
            architecture=lambda_.Architecture.ARM_64,
            handler="interceptor.handler",
            code=lambda_.Code.from_asset(str(INTERCEPTOR_DIR), exclude=["__pycache__"]),
            timeout=Duration.seconds(5),
            memory_size=128,
            log_group=logs.LogGroup(
                self, "InterceptorLogs", retention=logs.RetentionDays.ONE_MONTH
            ),
        )

        self.role = iam.Role(
            self,
            "Role",
            description="AgentCore Gateway: invoke member tools and interceptor, ask the engine",
            assumed_by=iam.ServicePrincipal(
                "bedrock-agentcore.amazonaws.com",
                conditions={
                    "StringEquals": {"aws:SourceAccount": Aws.ACCOUNT_ID},
                    "ArnLike": {"aws:SourceArn": f"{arn_base}:gateway/{gateway_name}-*"},
                },
            ),
        )
        for fn in [*functions.values(), self.interceptor]:
            fn.grant_invoke(self.role)

        engine = agentcore.CfnPolicyEngine(
            self, "PolicyEngine", name=engine_name, description="Member tools policies (SSC-07)"
        )
        self.role.add_to_policy(
            iam.PolicyStatement(
                sid="PolicyEngineConfiguration",
                actions=["bedrock-agentcore:GetPolicyEngine"],
                resources=[engine.attr_policy_engine_arn],
            )
        )
        self.role.add_to_policy(
            iam.PolicyStatement(
                sid="PolicyEngineAuthorization",
                actions=[
                    "bedrock-agentcore:AuthorizeAction",
                    "bedrock-agentcore:PartiallyAuthorizeActions",
                ],
                resources=[
                    engine.attr_policy_engine_arn,
                    f"{arn_base}:gateway/{gateway_name}-*",
                ],
            )
        )

        G = agentcore.CfnGateway
        self.gateway = G(
            self,
            "Gateway",
            name=gateway_name,
            description="Member services tools; authenticates the member, not the agent (SSC-07)",
            role_arn=self.role.role_arn,
            protocol_type="MCP",
            authorizer_type="CUSTOM_JWT",
            authorizer_configuration=G.AuthorizerConfigurationProperty(
                custom_jwt_authorizer=G.CustomJWTAuthorizerConfigurationProperty(
                    discovery_url=identity.discovery_url,
                    allowed_audience=[identity.client.user_pool_client_id],
                )
            ),
            interceptor_configurations=[
                G.GatewayInterceptorConfigurationProperty(
                    interceptor=G.InterceptorConfigurationProperty(
                        lambda_=G.LambdaInterceptorConfigurationProperty(
                            arn=self.interceptor.function_arn
                        )
                    ),
                    interception_points=["REQUEST"],
                    input_configuration=G.InterceptorInputConfigurationProperty(
                        pass_request_headers=True
                    ),
                )
            ],
            policy_engine_configuration=G.GatewayPolicyEngineConfigurationProperty(
                arn=engine.attr_policy_engine_arn, mode="ENFORCE"
            ),
        )
        # The role's policy must exist before the Gateway checks it.
        self.gateway.node.add_dependency(self.role)

        T = agentcore.CfnGatewayTarget
        targets = []
        for target_name, tools in TOOLS.items():
            target = T(
                self,
                f"Target-{target_name}",
                gateway_identifier=self.gateway.attr_gateway_identifier,
                name=target_name,
                description=f"Lambda target: {', '.join(t[0] for t in tools)}",
                target_configuration=T.TargetConfigurationProperty(
                    mcp=T.McpTargetConfigurationProperty(
                        lambda_=T.McpLambdaTargetConfigurationProperty(
                            lambda_arn=functions[target_name].function_arn,
                            tool_schema=T.ToolSchemaProperty(
                                inline_payload=[
                                    T.ToolDefinitionProperty(
                                        name=tool,
                                        description=description,
                                        input_schema=_schema(props, required),
                                    )
                                    for tool, description, props, required in tools
                                ]
                            ),
                        )
                    )
                ),
                credential_provider_configurations=[
                    T.CredentialProviderConfigurationProperty(
                        credential_provider_type="GATEWAY_IAM_ROLE"
                    )
                ],
                metadata_configuration=T.MetadataConfigurationProperty(
                    allowed_request_headers=[TOKEN_HEADER]
                ),
            )
            targets.append(target)

        # Policy names are unique per account, so they carry the deployment name.
        prefix = NAME.replace("-", "_")
        for policy_name, (description, statement) in cedar_policies(
            self.gateway.attr_gateway_arn
        ).items():
            policy = agentcore.CfnPolicy(
                self,
                f"Policy-{policy_name}",
                policy_engine_id=engine.attr_policy_engine_id,
                name=f"{prefix}_{policy_name}",
                description=description,
                validation_mode="FAIL_ON_ANY_FINDINGS",
                definition=agentcore.CfnPolicy.PolicyDefinitionProperty(
                    cedar=agentcore.CfnPolicy.CedarPolicyProperty(statement=statement)
                ),
            )
            for target in targets:
                policy.node.add_dependency(target)

        self.url = self.gateway.attr_gateway_url
