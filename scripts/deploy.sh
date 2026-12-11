#!/usr/bin/env bash
# Deploy the whole workload with CDK. Usage: scripts/deploy.sh [extra cdk args]
set -euo pipefail
cd "$(dirname "$0")/.."
CDK="npx -y aws-cdk@${CDK_CLI_VERSION:-2}"
uv sync --all-extras -q
$CDK synth --strict -q
$CDK diff PayerMemberServices --fail-on never  # show changes; the deploy gate is --require-approval
$CDK deploy PayerMemberServices --require-approval broadening --outputs-file cdk-outputs.json "$@"
