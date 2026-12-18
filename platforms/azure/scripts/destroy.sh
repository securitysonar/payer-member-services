#!/usr/bin/env bash
set -euo pipefail

# Clean teardown: deletes resource group, purges soft-deleted APIM/Foundry, removes Entra test artifacts.
# Usage: ./scripts/destroy.sh [resource-group] [location]

RG="${1:-rg-az-payer-member-services}"
LOCATION="${2:-eastus2}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOP="$(cd "$REPO_ROOT/../.." && pwd)"
UVPY="uv run --project $TOP --extra azure python"
OUTPUTS="$REPO_ROOT/deploy-outputs.json"

cd "$REPO_ROOT"

APIM_NAME=""
FOUNDRY_NAME=""
KV_NAME=""
PROJECT_EP=""
if [ -f "$OUTPUTS" ]; then
  APIM_NAME=$(python3 -c "import json; print(json.load(open('$OUTPUTS')).get('apimName', ''))")
  FOUNDRY_NAME=$(python3 -c "import json; print(json.load(open('$OUTPUTS')).get('foundryAccountName', ''))")
  KV_NAME=$(python3 -c "import json; print(json.load(open('$OUTPUTS')).get('keyVaultName', ''))")
  PROJECT_EP=$(python3 -c "import json; print(json.load(open('$OUTPUTS')).get('foundryProjectEndpoint', ''))")
fi

# Deleting the resource group does not remove Foundry hosted agents: on 2026-12-18 an agent
# from a deleted resource group came back, with open sessions, when the account was recreated
# under the same name. Delete the agent (force=true also ends its sessions) before anything else.
AGENT_NAME="neptune-member-services"
if [ -n "$PROJECT_EP" ]; then
  echo "0/4  Deleting Foundry hosted agent $AGENT_NAME and its sessions..."
  if az rest --method delete --resource https://ai.azure.com \
      --url "$PROJECT_EP/agents/$AGENT_NAME?api-version=2025-05-15-preview&force=true" -o none 2>/tmp/destroy-agent.err; then
    echo "     deleted"
  elif grep -qiE "not ?found" /tmp/destroy-agent.err; then
    echo "     no agent to delete"
  else
    echo "     WARNING: agent delete failed; it may return if the account name is reused:" >&2
    cat /tmp/destroy-agent.err >&2
  fi
fi

echo "1/4  Deleting resource group $RG..."
if az group exists --name "$RG" | grep -qi true; then
  az group delete --name "$RG" --yes
fi

if [ -n "$APIM_NAME" ]; then
  echo "2/4  Purging soft-deleted APIM service $APIM_NAME in $LOCATION..."
  az apim deletedservice purge --service-name "$APIM_NAME" --location "$LOCATION" 2>/dev/null || true
fi

if [ -n "$FOUNDRY_NAME" ]; then
  echo "3/4  Purging soft-deleted Microsoft Foundry account $FOUNDRY_NAME in $LOCATION..."
  az cognitiveservices account purge --name "$FOUNDRY_NAME" --resource-group "$RG" --location "$LOCATION" \
    || echo "     WARNING: Foundry purge failed; the account name stays reserved until the soft-delete period ends" >&2
fi

if [ -n "$KV_NAME" ]; then
  echo "3b/4 Purging soft-deleted Key Vault $KV_NAME in $LOCATION..."
  az keyvault purge --name "$KV_NAME" --location "$LOCATION" 2>/dev/null || true
fi

echo "4/4  Cleaning up synthetic Entra test users and app registrations..."
if [ -f "$OUTPUTS" ]; then
  $UVPY scripts/create_test_members.py --outputs "$OUTPUTS" --cleanup || true
fi
$UVPY scripts/setup_entra.py --cleanup || true

rm -rf "$REPO_ROOT/dist" "$REPO_ROOT/.msal_cache"
echo "Teardown complete."
