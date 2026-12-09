"""Synth checks for the CDK stack."""

import json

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


# --- M1: data and backend -------------------------------------------------


def _full() -> dict:
    return _template()


def _resources(template: dict, rtype: str) -> dict:
    return {k: v for k, v in template["Resources"].items() if v["Type"] == rtype}


def test_full_stack_retains_nothing() -> None:
    assert _retained(_full()) == []


def test_four_tables_on_demand() -> None:
    tables = _resources(_full(), "AWS::DynamoDB::GlobalTable")
    assert len(tables) == 4
    assert all(t["Properties"]["BillingMode"] == "PAY_PER_REQUEST" for t in tables.values())


def test_every_function_has_a_stack_owned_log_group() -> None:
    t = _full()
    groups = set(_resources(t, "AWS::Logs::LogGroup"))
    for fn in _resources(t, "AWS::Lambda::Function").values():
        logging = fn["Properties"].get("LoggingConfig", {})
        ref = logging.get("LogGroup", {}).get("Ref")
        handler = fn["Properties"].get("Handler")
        assert ref in groups, f"function without a stack log group: {handler}"


def _actions_by_handler(t: dict) -> dict[str, set[str]]:
    roles = {}
    for fn in _resources(t, "AWS::Lambda::Function").values():
        role = fn["Properties"]["Role"]["Fn::GetAtt"][0]
        roles[role] = fn["Properties"]["Handler"]
    actions: dict[str, set[str]] = {h: set() for h in roles.values()}
    for pol in _resources(t, "AWS::IAM::Policy").values():
        for role in pol["Properties"]["Roles"]:
            handler = roles.get(role["Ref"])
            if handler is None:
                continue
            for st in pol["Properties"]["PolicyDocument"]["Statement"]:
                a = st["Action"]
                actions[handler] |= set(a if isinstance(a, list) else [a])
    return actions


def test_backend_functions_get_least_privilege() -> None:
    actions = _actions_by_handler(_full())
    writes = {"dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem",
              "dynamodb:BatchWriteItem"}
    assert not actions["claims.handler"] & writes
    assert not actions["benefits.handler"] & writes
    assert actions["appeals.handler"] & writes == {"dynamodb:PutItem"}


def test_seed_loads_all_synthetic_members() -> None:
    t = _full()
    seeds = _resources(t, "Custom::AWS")
    assert len(seeds) == 1
    create = json.dumps(next(iter(seeds.values()))["Properties"]["Create"])
    for member in ("M1001", "M1002", "M1003"):
        assert member in create
