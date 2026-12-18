"""Independent record of every Gateway tool call (SSC-07, step 6).

A single-region trail that logs only AgentCore Gateway data events for this
stack's Gateway, with no management events, so it does not double-bill an
account trail that already logs them. Each ``InvokeGateway`` record carries
the Gateway request ID and the verified token's ``sub`` and ``jti``; the
backend audit lines carry the same request ID and ``jti``, which is the join.

CloudTrail writes the bucket. The agent's role and the Lambda roles have no
grant on it, so neither can add or change a record.

The bucket goes with the stack: export ``evidence/aws/ssc-07/`` before destroying.
"""

from aws_cdk import Aws, Duration, RemovalPolicy
from aws_cdk import aws_cloudtrail as cloudtrail
from aws_cdk import aws_iam as iam
from aws_cdk import aws_s3 as s3
from constructs import Construct

TRAIL_NAME = "payer-member-services-gateway"


class Audit(Construct):
    def __init__(self, scope: Construct, construct_id: str, *, gateway_arn: str) -> None:
        super().__init__(scope, construct_id)

        self.bucket = s3.Bucket(
            self,
            "TrailBucket",
            encryption=s3.BucketEncryption.S3_MANAGED,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            enforce_ssl=True,
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_ENFORCED,
            lifecycle_rules=[s3.LifecycleRule(expiration=Duration.days(30))],
            removal_policy=RemovalPolicy.DESTROY,
            auto_delete_objects=True,
        )
        trail_arn = (
            f"arn:{Aws.PARTITION}:cloudtrail:{Aws.REGION}:{Aws.ACCOUNT_ID}:trail/{TRAIL_NAME}"
        )
        service = iam.ServicePrincipal("cloudtrail.amazonaws.com")
        source = {"StringEquals": {"aws:SourceArn": trail_arn}}
        self.bucket.add_to_resource_policy(
            iam.PolicyStatement(
                sid="TrailAclCheck",
                principals=[service],
                actions=["s3:GetBucketAcl"],
                resources=[self.bucket.bucket_arn],
                conditions=source,
            )
        )
        self.bucket.add_to_resource_policy(
            iam.PolicyStatement(
                sid="TrailWrite",
                principals=[service],
                actions=["s3:PutObject"],
                resources=[self.bucket.arn_for_objects(f"AWSLogs/{Aws.ACCOUNT_ID}/*")],
                conditions=source,
            )
        )

        self.trail = cloudtrail.CfnTrail(
            self,
            "Trail",
            trail_name=TRAIL_NAME,
            s3_bucket_name=self.bucket.bucket_name,
            is_logging=True,
            is_multi_region_trail=False,
            include_global_service_events=False,
            enable_log_file_validation=True,
            advanced_event_selectors=[
                cloudtrail.CfnTrail.AdvancedEventSelectorProperty(
                    name="This stack's Gateway tool calls",
                    field_selectors=[
                        cloudtrail.CfnTrail.AdvancedFieldSelectorProperty(
                            field="eventCategory", equal_to=["Data"]
                        ),
                        cloudtrail.CfnTrail.AdvancedFieldSelectorProperty(
                            field="resources.type",
                            equal_to=["AWS::BedrockAgentCore::Gateway"],
                        ),
                        cloudtrail.CfnTrail.AdvancedFieldSelectorProperty(
                            field="resources.ARN", equal_to=[gateway_arn]
                        ),
                    ],
                )
            ],
        )
        # The trail checks the bucket policy when it is created.
        self.trail.node.add_dependency(self.bucket.policy)
