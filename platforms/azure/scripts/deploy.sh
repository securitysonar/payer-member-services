#!/usr/bin/env bash
set -euo pipefail

# Deploy M1+M2 Azure infrastructure, Entra ID apps, Function code, and Cosmos seed data.
# Usage: ./scripts/deploy.sh [resource-group] [location]
# Set APIM_PUBLISHER_EMAIL to your own address for APIM notifications (default: a placeholder).

RG="${1:-rg-az-payer-member-services}"
LOCATION="${2:-eastus2}"
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUTPUTS="$REPO_ROOT/deploy-outputs.json"

cd "$REPO_ROOT"

echo "1/6  Bootstrapping Entra ID app registrations and extension claim..."
uv run --no-project python scripts/setup_entra.py --outputs "$OUTPUTS"

MEMBER_ID_CLAIM=$(python3 -c "import json; print(json.load(open('$OUTPUTS'))['memberIdClaim'])")
TOOLS_APP_ID=$(python3 -c "import json; print(json.load(open('$OUTPUTS'))['toolsAppId'])")
FUNC_BACKEND_CLIENT_ID=$(python3 -c "import json; print(json.load(open('$OUTPUTS'))['functionsBackendClientId'])")
DEPLOYER_OID=$(az ad signed-in-user show --query id -o tsv)

echo "2/6  Creating resource group $RG in $LOCATION..."
az group create --name "$RG" --location "$LOCATION" --output none

echo "3/6  Deploying Bicep template (Cosmos DB + 3 Function Apps + APIM AI Gateway)..."
BICEP_OUT=$(az deployment group create \
  --resource-group "$RG" \
  --template-file infra/main.bicep \
  --parameters infra/parameters/dev.bicepparam \
  --parameters location="$LOCATION" \
               deployerPrincipalId="$DEPLOYER_OID" \
               memberIdClaim="$MEMBER_ID_CLAIM" \
               toolsAppId="$TOOLS_APP_ID" \
               functionsBackendClientId="$FUNC_BACKEND_CLIENT_ID" \
               publisherEmail="${APIM_PUBLISHER_EMAIL:-apim-admin@example.com}" \
  --query properties.outputs \
  -o json)

python3 - "$OUTPUTS" "$BICEP_OUT" <<'PY'
import json, sys
path, raw = sys.argv[1], sys.argv[2]
data = json.loads(open(path, encoding="utf-8").read())
for k, v in json.loads(raw).items():
    data[k] = v["value"]
open(path, "w", encoding="utf-8").write(json.dumps(data, indent=2) + "\n")
PY

APIM_PRINCIPAL_ID=$(python3 -c "import json; print(json.load(open('$OUTPUTS'))['apimPrincipalId'])")
AGENT_PRINCIPAL_ID=$(python3 -c "import json; print(json.load(open('$OUTPUTS'))['agentPrincipalId'])")
FOUNDRY_PROJECT_PRINCIPAL_ID=$(python3 -c "import json; print(json.load(open('$OUTPUTS')).get('foundryProjectPrincipalId', ''))")
COSMOS_ENDPOINT=$(python3 -c "import json; print(json.load(open('$OUTPUTS'))['cosmosEndpoint'])")
FUNC_CLAIMS=$(python3 -c "import json; print(json.load(open('$OUTPUTS'))['claimsFunctionAppName'])")
FUNC_BENEFITS=$(python3 -c "import json; print(json.load(open('$OUTPUTS'))['benefitsFunctionAppName'])")
FUNC_APPEALS=$(python3 -c "import json; print(json.load(open('$OUTPUTS'))['appealsFunctionAppName'])")

echo "4/7  Assigning Gateway.Invoke to APIM MI and OBO FICs to Agent app..."
uv run --no-project python scripts/setup_entra.py \
  --outputs "$OUTPUTS" \
  --assign-apim-principal-id "$APIM_PRINCIPAL_ID" \
  --agent-uami-principal-id "$AGENT_PRINCIPAL_ID" \
  --foundry-project-principal-id "$FOUNDRY_PROJECT_PRINCIPAL_ID" >/dev/null

echo "5/7  Packaging and deploying the three isolated Function Apps..."
uv run --no-project python scripts/package_functions.py --out-dir dist
az functionapp deployment source config-zip -g "$RG" -n "$FUNC_CLAIMS" --src dist/func_claims.zip --build-remote true --output none
az functionapp deployment source config-zip -g "$RG" -n "$FUNC_BENEFITS" --src dist/func_benefits.zip --build-remote true --output none
az functionapp deployment source config-zip -g "$RG" -n "$FUNC_APPEALS" --src dist/func_appeals.zip --build-remote true --output none

echo "6/7  Seeding synthetic data into Cosmos DB..."
uv run --no-project python scripts/seed_cosmos.py --endpoint "$COSMOS_ENDPOINT"

echo "7/7  Building @sha256-pinned Hosted Agent image and registering Foundry agent version..."
uv run --no-project --extra agent python scripts/deploy_agent.py --outputs "$OUTPUTS"

echo "Deploy complete. Outputs written to $OUTPUTS"
