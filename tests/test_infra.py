"""Synth checks: the stack must be fully removable by `cdk destroy`."""

import aws_cdk as cdk
from aws_cdk import RemovalPolicy, aws_dynamodb, aws_logs
from aws_cdk.assertions import Template
from member_services_infra.stack import MemberServicesStack


def _template(extra=None) -> dict:
    app = cdk.App()
    stack = MemberServicesStack(app, "Test")
    if extra:
        extra(stack)
    return Template.from_stack(stack).to_json()


def _retained(template: dict) -> list[str]:
    return [
        name
        for name, res in template.get("Resources", {}).items()
        if res.get("DeletionPolicy", "Delete") != "Delete"
        or res.get("UpdateReplacePolicy", "Delete") != "Delete"
    ]


def test_stack_synthesizes() -> None:
    _template()


def test_aspect_overrides_retaining_defaults() -> None:
    def add_retaining_resources(stack) -> None:
        aws_dynamodb.Table(
            stack,
            "Probe",
            partition_key=aws_dynamodb.Attribute(
                name="pk", type=aws_dynamodb.AttributeType.STRING
            ),
            removal_policy=RemovalPolicy.RETAIN,
        )
        aws_logs.LogGroup(stack, "ProbeLogs")

    assert _retained(_template(add_retaining_resources)) == []
