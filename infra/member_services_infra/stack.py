"""One stack for the whole workload.

A single stack keeps `cdk destroy` to one command with no cross-stack exports
to unwind. Areas are added as constructs in later milestones: identity
(Cognito), data (DynamoDB), backend (Lambda), gateway (AgentCore Gateway,
interceptor, Cedar policy engine), agent (AgentCore Runtime) and audit
(CloudTrail).
"""

from aws_cdk import Aspects, Stack, Tags
from constructs import Construct

from member_services_infra.backend import Backend
from member_services_infra.data import Data
from member_services_infra.destroyable import DestroyEverything


class MemberServicesStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        Tags.of(self).add("project", "payer-member-services")
        Tags.of(self).add("data", "synthetic")
        Aspects.of(self).add(DestroyEverything())

        self.data = Data(self, "Data")
        self.backend = Backend(self, "Backend", self.data)
