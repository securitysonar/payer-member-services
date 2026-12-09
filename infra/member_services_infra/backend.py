"""Backend Lambdas behind the tool gateway: claims, benefits, appeals.

Each function gets only the table access its tools need, and verifies the
member's ID token itself against the user pool (``MEMBER_TOKEN_*``).
"""

from pathlib import Path

from aws_cdk import Duration
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from constructs import Construct

from member_services_infra.bundling import python_code
from member_services_infra.data import Data
from member_services_infra.identity import Identity

LAMBDA_DIR = Path(__file__).resolve().parents[2] / "backend" / "lambdas"


class Backend(Construct):
    def __init__(
        self, scope: Construct, construct_id: str, data: Data, identity: Identity
    ) -> None:
        super().__init__(scope, construct_id)
        code = python_code(LAMBDA_DIR)
        token_env = {
            "MEMBER_TOKEN_ISSUER": identity.issuer,
            "MEMBER_TOKEN_AUDIENCE": identity.client.user_pool_client_id,
        }

        def fn(fid: str, module: str, env: dict[str, str]) -> lambda_.Function:
            return lambda_.Function(
                self,
                fid,
                runtime=lambda_.Runtime.PYTHON_3_12,
                architecture=lambda_.Architecture.ARM_64,
                handler=f"{module}.handler",
                code=code,
                timeout=Duration.seconds(10),
                memory_size=256,
                environment={**env, **token_env},
                log_group=logs.LogGroup(self, f"{fid}Logs", retention=logs.RetentionDays.ONE_MONTH),
            )

        self.claims = fn("Claims", "claims", {"CLAIMS_TABLE": data.claims.table_name})
        data.claims.grant_read_data(self.claims)

        self.benefits = fn(
            "Benefits",
            "benefits",
            {"MEMBERS_TABLE": data.members.table_name, "PLANS_TABLE": data.plans.table_name},
        )
        data.members.grant_read_data(self.benefits)
        data.plans.grant_read_data(self.benefits)

        self.appeals = fn(
            "Appeals",
            "appeals",
            {"CLAIMS_TABLE": data.claims.table_name, "APPEALS_TABLE": data.appeals.table_name},
        )
        data.claims.grant_read_data(self.appeals)
        data.appeals.grant(self.appeals, "dynamodb:PutItem")

        self.functions = {
            "claims": self.claims,
            "benefits": self.benefits,
            "appeals": self.appeals,
        }
