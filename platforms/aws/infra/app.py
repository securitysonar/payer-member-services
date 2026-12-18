import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

import aws_cdk as cdk  # noqa: E402
from member_services_infra.stack import MemberServicesStack  # noqa: E402

app = cdk.App()
MemberServicesStack(
    app,
    "PayerMemberServices",
    env=cdk.Environment(
        account=os.environ.get("CDK_DEFAULT_ACCOUNT"),
        region=os.environ.get("CDK_DEFAULT_REGION", "us-east-2"),
    ),
    termination_protection=False,
)
app.synth()
