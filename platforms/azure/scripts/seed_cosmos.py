#!/usr/bin/env python3
"""Idempotently load synthetic seed data into Azure Cosmos DB for NoSQL.

Uses Entra RBAC (DefaultAzureCredential) because ``disableLocalAuth: true`` is
enforced on the Cosmos DB account (SSC-03). Requires the caller to hold the
Cosmos DB Built-in Data Contributor SQL role on the target database.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from azure.cosmos import CosmosClient
from azure.identity import DefaultAzureCredential

REPO_ROOT = Path(__file__).resolve().parents[3]
SEED_DIR = REPO_ROOT / "core" / "neptune_core" / "seed"

CONTAINERS = (
    ("Members", "members.json", "memberId"),
    ("Plans", "plans.json", "planId"),
    ("Claims", "claims.json", "claimId"),
)


def seed_cosmos(endpoint: str, database_name: str) -> dict[str, int]:
    client = CosmosClient(url=endpoint, credential=DefaultAzureCredential())
    db = client.get_database_client(database_name)
    counts: dict[str, int] = {}
    for container_name, filename, id_field in CONTAINERS:
        container = db.get_container_client(container_name)
        records = json.loads((SEED_DIR / filename).read_text(encoding="utf-8"))
        for record in records:
            item = {"id": record[id_field], **record}
            container.upsert_item(body=item)
        counts[container_name] = len(records)
    return counts


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed Neptune Healthcare Cosmos DB containers.")
    parser.add_argument(
        "--endpoint",
        default=os.environ.get("COSMOS_ENDPOINT", ""),
        help="Cosmos DB account endpoint URI (or set COSMOS_ENDPOINT).",
    )
    parser.add_argument(
        "--database",
        default=os.environ.get("COSMOS_DATABASE", "neptune-healthcare"),
        help="Cosmos DB SQL database name.",
    )
    args = parser.parse_args()
    if not args.endpoint:
        parser.error("--endpoint or COSMOS_ENDPOINT is required")
    counts = seed_cosmos(args.endpoint, args.database)
    print(json.dumps({"seeded": counts}, indent=2))


if __name__ == "__main__":
    main()
