"""One stack for the whole workload.

A single stack keeps `cdk destroy` to one command with no cross-stack exports
to unwind. Areas are added as constructs in later milestones: identity
(Cognito), data (DynamoDB), backend (Lambda), gateway (AgentCore Gateway,
interceptor, Cedar policy engine), agent (AgentCore Runtime) and audit
(CloudTrail).
"""

from aws_cdk import Aspects, CfnOutput, Stack, Tags
from constructs import Construct

from member_services_infra.agent import MemberAgent
from member_services_infra.audit import Audit
from member_services_infra.backend import Backend
from member_services_infra.data import Data
from member_services_infra.destroyable import DestroyEverything
from member_services_infra.gateway import Gateway
from member_services_infra.identity import Identity


class MemberServicesStack(Stack):
    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        super().__init__(scope, construct_id, **kwargs)
        Tags.of(self).add("project", "payer-member-services")
        Tags.of(self).add("data", "synthetic")
        Aspects.of(self).add(DestroyEverything())

        self.identity = Identity(self, "Identity")
        self.data = Data(self, "Data")
        self.backend = Backend(self, "Backend", self.data, self.identity)
        self.gateway = Gateway(
            self, "Gateway", identity=self.identity, functions=self.backend.functions
        )

        self.audit = Audit(self, "Audit", gateway_arn=self.gateway.gateway.attr_gateway_arn)

        self.agent = MemberAgent(
            self, "Agent", identity=self.identity, gateway_url=self.gateway.url
        )

        CfnOutput(self, "RuntimeArn", value=self.agent.arn)
        CfnOutput(self, "GatewayUrl", value=self.gateway.url)
        CfnOutput(self, "UserPoolId", value=self.identity.user_pool.user_pool_id)
        CfnOutput(self, "AppClientId", value=self.identity.client.user_pool_client_id)
        CfnOutput(self, "GatewayArn", value=self.gateway.gateway.attr_gateway_arn)
        CfnOutput(self, "TrailBucket", value=self.audit.bucket.bucket_name)
