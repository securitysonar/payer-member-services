"""Backend Lambdas behind the tool gateway: claims, benefits, appeals.

Each function gets only the table access its tools need. Who may invoke them
is set in M2, when the Gateway's role is created.
"""

from pathlib import Path

from aws_cdk import Duration
from aws_cdk import aws_lambda as lambda_
from aws_cdk import aws_logs as logs
from constructs import Construct

from member_services_infra.data import Data

LAMBDA_DIR = Path(__file__).resolve().parents[2] / "backend" / "lambdas"


class Backend(Construct):
    def __init__(self, scope: Construct, construct_id: str, data: Data) -> None:
        super().__init__(scope, construct_id)
        code = lambda_.Code.from_asset(str(LAMBDA_DIR), exclude=["__pycache__", "*.pyc"])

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
                environment=env,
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
