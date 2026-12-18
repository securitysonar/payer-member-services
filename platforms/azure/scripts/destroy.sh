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
if [ -f "$OUTPUTS" ]; then
  APIM_NAME=$(python3 -c "import json; print(json.load(open('$OUTPUTS')).get('apimName', ''))")
  FOUNDRY_NAME=$(python3 -c "import json; print(json.load(open('$OUTPUTS')).get('foundryAccountName', ''))")
  KV_NAME=$(python3 -c "import json; print(json.load(open('$OUTPUTS')).get('keyVaultName', ''))")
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
  az cognitiveservices account purge --name "$FOUNDRY_NAME" --resource-group "$RG" --location "$LOCATION" 2>/dev/null || true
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
