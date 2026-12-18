"""The member services agent on AgentCore Runtime (direct code deployment).

- Code: a zip of ``agent/`` plus its requirements, built for Linux arm64 with
  uv and published by CDK as an S3 asset.
- Inbound: the Runtime's JWT authorizer accepts access tokens for the app
  client. The ID token arrives in an allowlisted custom header, unchecked by
  the Runtime; the agent verifies both tokens itself.
- Execution role: logs, traces, metrics, workload tokens, and the one model.
  It has no Gateway permission: the agent reaches tools only with the
  member's own token.
"""

from pathlib import Path

from aws_cdk import Aws, BundlingOptions, DockerImage
from aws_cdk import aws_bedrockagentcore as agentcore
from aws_cdk import aws_iam as iam
from aws_cdk import aws_s3_assets as s3_assets
from constructs import Construct

from member_services_infra.bundling import UvBundling
from member_services_infra.identity import Identity

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent"
RUNTIME_NAME = "payer_member_services"
ID_TOKEN_HEADER = "X-Amzn-Bedrock-AgentCore-Runtime-Custom-Id-Token"  # noqa: S105
# Claude Sonnet 5.x models are listed in this account but not enabled
# ("not available for this account", 2026-12-08); Sonnet 4.6 is.
MODEL_ID = "us.anthropic.claude-sonnet-4-6"
# Regions the us. inference profile routes to (GetInferenceProfile, 2026-12-08).
MODEL_REGIONS = ["us-east-1", "us-east-2", "us-west-2"]
PYTHON = "3.13"


class MemberAgent(Construct):
    def __init__(
        self, scope: Construct, construct_id: str, *, identity: Identity, gateway_url: str
    ) -> None:
        super().__init__(scope, construct_id)
        region, account = Aws.REGION, Aws.ACCOUNT_ID
        arn_base = f"arn:aws:bedrock-agentcore:{region}:{account}"
        log_groups = (
            f"arn:aws:logs:{region}:{account}:log-group:/aws/bedrock-agentcore/runtimes/"
            f"{RUNTIME_NAME}-*"
        )

        code = s3_assets.Asset(
            self,
            "Code",
            path=str(AGENT_DIR),
            exclude=["**/__pycache__", "*.pyc"],
            bundling=BundlingOptions(
                image=DockerImage.from_registry(f"public.ecr.aws/sam/build-python{PYTHON}"),
                platform="linux/arm64",
                command=["bash", "-c",
                         "pip install --only-binary :all: -r requirements.txt -t /asset-output"
                         " && cp -r main.py member_services /asset-output/"],
                local=UvBundling(
                    AGENT_DIR,
                    python=PYTHON,
                    platform="aarch64-manylinux2014",
                    include=["main.py", "member_services"],
                ),
            ),
        )

        self.role = iam.Role(
            self,
            "ExecutionRole",
            description="Member services agent runtime; no Gateway access",
            assumed_by=iam.ServicePrincipal(
                "bedrock-agentcore.amazonaws.com",
                conditions={
                    "StringEquals": {"aws:SourceAccount": account},
                    "ArnLike": {"aws:SourceArn": f"{arn_base}:*"},
                },
            ),
        )
        code.grant_read(self.role)

        def allow(sid: str, actions: list[str], resources: list[str], conditions=None) -> None:
            self.role.add_to_policy(
                iam.PolicyStatement(
                    sid=sid, actions=actions, resources=resources, conditions=conditions
                )
            )

        allow("RuntimeLogGroups",
              ["logs:DescribeLogStreams", "logs:CreateLogGroup"], [log_groups])
        allow("DescribeLogGroups", ["logs:DescribeLogGroups"],
              [f"arn:aws:logs:{region}:{account}:log-group:*"])
        allow("RuntimeLogWrite", ["logs:CreateLogStream", "logs:PutLogEvents"],
              [f"{log_groups}:log-stream:*"])
        allow("Tracing", ["xray:PutTraceSegments", "xray:PutTelemetryRecords",
                          "xray:GetSamplingRules", "xray:GetSamplingTargets"], ["*"])
        allow("AgentCoreMetrics", ["cloudwatch:PutMetricData"], ["*"],
              {"StringEquals": {"cloudwatch:namespace": "bedrock-agentcore"}})
        allow("WorkloadTokens",
              ["bedrock-agentcore:GetWorkloadAccessToken",
               "bedrock-agentcore:GetWorkloadAccessTokenForJWT"],
              [f"{arn_base}:workload-identity-directory/default",
               f"{arn_base}:workload-identity-directory/default/workload-identity/"
               f"{RUNTIME_NAME}-*"])
        self.role.add_to_policy(
            iam.PolicyStatement(
                sid="DenyCallerSuppliedUserIds",
                effect=iam.Effect.DENY,
                actions=["bedrock-agentcore:GetWorkloadAccessTokenForUserId",
                         "bedrock-agentcore:InvokeAgentRuntimeForUser"],
                resources=["*"],
            )
        )
        foundation = MODEL_ID.split(".", 1)[1]
        allow("InvokeModel",
              ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
              [f"arn:aws:bedrock:{region}:{account}:inference-profile/{MODEL_ID}"]
              + [f"arn:aws:bedrock:{r}::foundation-model/{foundation}" for r in MODEL_REGIONS])

        R = agentcore.CfnRuntime
        self.runtime = R(
            self,
            "Runtime",
            agent_runtime_name=RUNTIME_NAME,
            description="Payer member services agent (synthetic data, SSC-07)",
            role_arn=self.role.role_arn,
            agent_runtime_artifact=R.AgentRuntimeArtifactProperty(
                code_configuration=R.CodeConfigurationProperty(
                    code=R.CodeProperty(
                        s3=R.S3LocationProperty(
                            bucket=code.s3_bucket_name, prefix=code.s3_object_key
                        )
                    ),
                    runtime=f"PYTHON_{PYTHON.replace('.', '_')}",
                    entry_point=["main.py"],
                )
            ),
            network_configuration=R.NetworkConfigurationProperty(network_mode="PUBLIC"),
            protocol_configuration="HTTP",
            authorizer_configuration=R.AuthorizerConfigurationProperty(
                custom_jwt_authorizer=R.CustomJWTAuthorizerConfigurationProperty(
                    discovery_url=identity.discovery_url,
                    allowed_clients=[identity.client.user_pool_client_id],
                )
            ),
            request_header_configuration=R.RequestHeaderConfigurationProperty(
                request_header_allowlist=["Authorization", ID_TOKEN_HEADER]
            ),
            environment_variables={
                "MEMBER_TOKEN_ISSUER": identity.issuer,
                "MEMBER_TOKEN_AUDIENCE": identity.client.user_pool_client_id,
                "GATEWAY_URL": gateway_url,
                "MODEL_ID": MODEL_ID,
            },
        )
        self.runtime.node.add_dependency(self.role)
        self.arn = self.runtime.attr_agent_runtime_arn
