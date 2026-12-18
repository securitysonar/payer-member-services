#!/usr/bin/env bash
# Tear the whole workload down with CDK, then report anything AWS created
# outside CloudFormation that would otherwise be left behind (and bill).
# Usage: scripts/destroy.sh [--delete-leftovers]
set -euo pipefail
cd "$(dirname "$0")/.."
CDK="npx -y aws-cdk@${CDK_CLI_VERSION:-2}"
STACK=PayerMemberServices
REGION="${CDK_DEFAULT_REGION:-${AWS_REGION:-us-east-2}}"

uv sync --all-extras -q
$CDK destroy "$STACK" --force

if aws cloudformation describe-stacks --stack-name "$STACK" --region "$REGION" >/dev/null 2>&1; then
  echo "ERROR: stack $STACK still exists in $REGION" >&2
  exit 1
fi

# Log groups created by services at runtime are not owned by the stack, and a
# Lambda invoked during delete (the seed custom resource) can recreate its
# stack-named log group seconds after CloudFormation removed it. Wait, then look.
sleep "${LEFTOVER_WAIT_SECONDS:-45}"
# (while-read, not mapfile: macOS ships bash 3.2)
leftovers=()
while IFS= read -r lg; do
  leftovers+=("$lg")
done < <(
  for prefix in "$STACK-" /aws/bedrock-agentcore/runtimes/payer_member_services /aws/lambda/PayerMemberServices- /aws/vendedlogs/bedrock-agentcore/payer-member-services; do
    aws logs describe-log-groups --region "$REGION" --log-group-name-prefix "$prefix" \
      --query 'logGroups[].logGroupName' --output text | tr '\t' '\n'
  done | sed '/^$/d;/^None$/d'
)

if [ -z "${leftovers[*]:-}" ]; then
  echo "Destroyed: no stack, no leftover log groups."
  exit 0
fi

printf 'Leftover log groups:\n'; printf '  %s\n' "${leftovers[@]}"
if [ "${1:-}" = "--delete-leftovers" ]; then
  for lg in "${leftovers[@]}"; do
    aws logs delete-log-group --region "$REGION" --log-group-name "$lg"
  done
  echo "Deleted leftover log groups."
else
  echo "Re-run with --delete-leftovers to remove them."
  exit 2
fi
