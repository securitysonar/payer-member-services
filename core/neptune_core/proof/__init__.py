"""Platform plugin registry and SSC-07 adapter contract."""

from __future__ import annotations

import importlib.util
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol


@dataclass(frozen=True)
class PlatformInfo:
    name: str
    display_name: str
    status: str
    iac: str
    idp: str
    agent_runtime: str
    gateway: str
    datastore: str
    audit_sink: str
    path: Path


class PlatformAdapter(Protocol):
    """Contract implemented by each ``platforms/<name>/adapter.py``."""

    platform_name: str

    def run_proof(self, **kwargs: Any) -> int: ...


def discover_platforms(repo_root: Path) -> dict[str, PlatformInfo]:
    """Discover every platform directory containing ``platform.json``."""
    platforms_dir = repo_root / "platforms"
    found: dict[str, PlatformInfo] = {}
    if not platforms_dir.is_dir():
        return found
    for child in sorted(platforms_dir.iterdir()):
        manifest = child / "platform.json"
        if not child.is_dir() or not manifest.is_file():
            continue
        data = json.loads(manifest.read_text(encoding="utf-8"))
        found[data["name"]] = PlatformInfo(
            name=data["name"],
            display_name=data["display_name"],
            status=data["status"],
            iac=data["iac"],
            idp=data["idp"],
            agent_runtime=data["agent_runtime"],
            gateway=data["gateway"],
            datastore=data["datastore"],
            audit_sink=data["audit_sink"],
            path=child,
        )
    return found


def load_adapter(repo_root: Path, platform_name: str) -> Any:
    """Dynamically load ``platforms/<platform_name>/adapter.py``."""
    adapter_path = repo_root / "platforms" / platform_name / "adapter.py"
    if not adapter_path.is_file():
        available = sorted(discover_platforms(repo_root))
        raise ValueError(f"Unknown platform {platform_name!r}; available: {available}")
    spec = importlib.util.spec_from_file_location(f"neptune_platform_{platform_name}", adapter_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load adapter module from {adapter_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
