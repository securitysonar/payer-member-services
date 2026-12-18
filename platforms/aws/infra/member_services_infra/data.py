"""DynamoDB tables and the synthetic seed load."""

import hashlib
import json
from pathlib import Path
from typing import Any

from aws_cdk import RemovalPolicy
from aws_cdk import aws_dynamodb as ddb
from aws_cdk import aws_logs as logs
from aws_cdk import custom_resources as cr
from constructs import Construct

SEED_DIR = Path(__file__).resolve().parents[4] / "core" / "neptune_core" / "seed"
MAX_BATCH = 25


def to_ddb(value: Any) -> dict:
    """Plain JSON value -> DynamoDB attribute value (for BatchWriteItem)."""
    if value is None:
        return {"NULL": True}
    if isinstance(value, bool):
        return {"BOOL": value}
    if isinstance(value, (int, float)):
        return {"N": str(value)}
    if isinstance(value, str):
        return {"S": value}
    if isinstance(value, list):
        return {"L": [to_ddb(v) for v in value]}
    if isinstance(value, dict):
        return {"M": {k: to_ddb(v) for k, v in value.items()}}
    raise TypeError(f"unsupported seed value: {value!r}")


def load_seed(name: str) -> list[dict]:
    return json.loads((SEED_DIR / f"{name}.json").read_text())


class Data(Construct):
    def __init__(self, scope: Construct, construct_id: str) -> None:
        super().__init__(scope, construct_id)

        def table(tid: str, pk: str, sk: str | None = None) -> ddb.TableV2:
            return ddb.TableV2(
                self,
                tid,
                partition_key=ddb.Attribute(name=pk, type=ddb.AttributeType.STRING),
                sort_key=ddb.Attribute(name=sk, type=ddb.AttributeType.STRING) if sk else None,
                billing=ddb.Billing.on_demand(),
                removal_policy=RemovalPolicy.DESTROY,
            )

        self.members = table("Members", "memberId")
        self.plans = table("Plans", "planId")
        self.claims = table("Claims", "memberId", "claimId")
        self.appeals = table("Appeals", "memberId", "appealId")

        seeds = {
            self.members: load_seed("members"),
            self.plans: load_seed("plans"),
            self.claims: load_seed("claims"),
        }
        if sum(len(items) for items in seeds.values()) > MAX_BATCH:
            raise ValueError("seed is larger than one BatchWriteItem call (25 items)")
        digest = hashlib.sha256(
            json.dumps([seeds[t] for t in seeds], sort_keys=True).encode()
        ).hexdigest()[:16]
        call = cr.AwsSdkCall(
            service="DynamoDB",
            action="batchWriteItem",
            parameters={
                "RequestItems": {
                    t.table_name: [
                        {"PutRequest": {"Item": {k: to_ddb(v) for k, v in item.items()}}}
                        for item in items
                    ]
                    for t, items in seeds.items()
                }
            },
            physical_resource_id=cr.PhysicalResourceId.of(f"seed-{digest}"),
        )
        cr.AwsCustomResource(
            self,
            "Seed",
            on_create=call,
            on_update=call,
            install_latest_aws_sdk=False,
            log_group=logs.LogGroup(self, "SeedLogs", retention=logs.RetentionDays.ONE_WEEK),
            policy=cr.AwsCustomResourcePolicy.from_sdk_calls(
                resources=[t.table_arn for t in seeds]
            ),
        )
