"""Runtime configuration, from environment variables set by the CDK stack."""

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    issuer: str
    client_id: str
    gateway_url: str
    model_id: str
    region: str


def load() -> Config:
    return Config(
        issuer=os.environ["MEMBER_TOKEN_ISSUER"],
        client_id=os.environ["MEMBER_TOKEN_AUDIENCE"],
        gateway_url=os.environ.get("GATEWAY_URL", ""),
        model_id=os.environ.get("MODEL_ID", ""),
        region=os.environ.get("AWS_REGION", "us-east-2"),
    )
