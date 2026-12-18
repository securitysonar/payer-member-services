#!/usr/bin/env python3
"""Unified SSC-07 & SSC-14 proof dispatcher across all discovered platforms.

Usage:
  uv run python scripts/prove_ssc07.py --list
  uv run --extra aws python scripts/prove_ssc07.py --platform aws
  uv run --extra azure python scripts/prove_ssc07.py --platform azure
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from neptune_core.proof import discover_platforms, load_adapter

REPO_ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    parser = argparse.ArgumentParser(description="Run SSC-07 proof against a target platform.")
    parser.add_argument(
        "--platform", help="Target platform name (aws, azure, gcp, oci, onug-plane)"
    )
    parser.add_argument("--list", action="store_true", help="List available platforms and exit")
    parser.add_argument("--outputs", default="", help="Optional deploy-outputs.json path")
    parser.add_argument("--stack", default="PayerMemberServices", help="AWS CloudFormation stack")
    parser.add_argument(
        "--resource-group", default="rg-az-payer-member-services", help="Azure resource group"
    )
    args = parser.parse_args()

    platforms = discover_platforms(REPO_ROOT)
    if args.list or not args.platform:
        print(f"{'PLATFORM':<14} {'STATUS':<15} {'IAC':<28} DISPLAY NAME")
        for info in platforms.values():
            print(f"{info.name:<14} {info.status:<15} {info.iac:<28} {info.display_name}")
        return 0 if args.list else 2

    adapter = load_adapter(REPO_ROOT, args.platform)
    return int(
        adapter.run_proof(
            outputs=args.outputs or None,
            stack=args.stack,
            resource_group=args.resource_group,
        )
    )


if __name__ == "__main__":
    sys.exit(main())
