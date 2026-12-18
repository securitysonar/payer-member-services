"""Azure Cosmos DB for NoSQL data-plane client using Managed Identity (SSC-03).

Local auth keys are disabled on the Cosmos DB account (``disableLocalAuth: true``).
Each Function App authenticates solely with its dedicated User-Assigned Managed
Identity (configured via ``AZURE_CLIENT_ID``) and receives container-scoped SQL
RBAC permissions.
"""

from __future__ import annotations

import os
from functools import lru_cache
from typing import Any

from azure.cosmos import ContainerProxy, CosmosClient
from azure.cosmos.exceptions import CosmosResourceNotFoundError
from azure.identity import DefaultAzureCredential

DEFAULT_DATABASE = "neptune-healthcare"


@lru_cache(maxsize=1)
def _cosmos_client() -> CosmosClient:
    endpoint = os.environ["COSMOS_ENDPOINT"]
    return CosmosClient(url=endpoint, credential=DefaultAzureCredential())


@lru_cache(maxsize=8)
def get_container(env_var: str, default_name: str) -> ContainerProxy:
    db_name = os.environ.get("COSMOS_DATABASE", DEFAULT_DATABASE)
    container_name = os.environ.get(env_var, default_name)
    return _cosmos_client().get_database_client(db_name).get_container_client(container_name)


def strip_cosmos_meta(item: dict[str, Any]) -> dict[str, Any]:
    """Remove Cosmos DB system properties (``_*``) and internal ``id`` key."""
    return {k: v for k, v in item.items() if not k.startswith("_") and k != "id"}


def read_item_or_none(
    container: Any,
    item_id: str,
    partition_key: str,
) -> dict[str, Any] | None:
    """Point-read a single item strictly under ``partition_key``, returning None on 404."""
    try:
        item = container.read_item(item=item_id, partition_key=partition_key)
    except CosmosResourceNotFoundError:
        return None
    return strip_cosmos_meta(item)
