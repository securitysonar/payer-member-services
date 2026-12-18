"""Make every resource in a scope removable by `cdk destroy`.

This workload holds only synthetic data, so nothing in it should outlive the
stack. The aspect sets a DESTROY deletion policy on every CloudFormation
resource, which also overrides construct defaults that retain data (DynamoDB
tables, log groups, KMS keys). S3 buckets still need `auto_delete_objects=True`
where they are created, because CloudFormation can't delete a non-empty bucket.
"""

import jsii
from aws_cdk import CfnResource, IAspect, RemovalPolicy
from constructs import IConstruct


@jsii.implements(IAspect)
class DestroyEverything:
    def visit(self, node: IConstruct) -> None:
        if isinstance(node, CfnResource):
            node.apply_removal_policy(RemovalPolicy.DESTROY)
