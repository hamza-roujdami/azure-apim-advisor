#!/usr/bin/env bash
# Deploy the test lab: Foundry (project, models, agents), one classic API Management Premium instance,
# scenarios, and consumers (Foundry connections, prompt and hosted agents, Container Apps agents).
# LAB ONLY: this writes to the subscription you pass. The assessment tool itself never writes.
# Usage: lab/deploy.sh <subscription-id> [resource-group] [region]
set -euo pipefail

SUB="${1:?subscription id required}"
RG="${2:-rg-apimassess-lab}"
LOC="${3:-uaenorth}"
HERE="$(cd "$(dirname "$0")" && pwd)"
dep() { az deployment group create --subscription "$SUB" -g "$RG" "$@" -o none; }

az group create --subscription "$SUB" -n "$RG" -l "$LOC" --tags purpose=apim-assessment-lab -o none

# Public CA certificate only (no private key), for the "CA certificate in global list" scenario.
TMP="$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/k.pem" -out "$TMP/c.pem" -days 365 -subj "/CN=Contoso Lab Root CA" 2>/dev/null
openssl x509 -in "$TMP/c.pem" -outform der -out "$TMP/c.der"
CA="$(base64 < "$TMP/c.der" | tr -d '\n')"
rm -rf "$TMP"

echo "1/5 Base: Foundry, network, API Management (Premium with VNet can take 60-90 minutes)..."
dep -n base -f "$HERE/infra/base.bicep" -p caCertificateBase64="$CA"
OUT="$(az deployment group show --subscription "$SUB" -g "$RG" -n base --query properties.outputs -o json)"
FDY="$(jq -r .foundryName.value <<<"$OUT")"; PROJ="$(jq -r .projectName.value <<<"$OUT")"
KV="$(jq -r .kvName.value <<<"$OUT")"; APPI="$(jq -r .appiName.value <<<"$OUT")"; CAE="$(jq -r .acaEnvName.value <<<"$OUT")"
APIM="$(jq -r .apimName.value <<<"$OUT")"

echo "2/5 Scenarios (hardened, partial and legacy patterns side by side)..."
dep -n scenarios -f "$HERE/infra/scenarios.bicep" -p apimName="$APIM" foundryName="$FDY" kvName="$KV" appiName="$APPI"

echo "3/5 Consumers: Foundry connections and Container Apps agents..."
dep -n consumers -f "$HERE/infra/consumers.bicep" \
  -p foundryName="$FDY" projectName="$PROJ" acaEnvName="$CAE" apimName="$APIM"
ENDPOINT="$(az deployment group show --subscription "$SUB" -g "$RG" -n consumers --query properties.outputs.projectEndpoint.value -o tsv)"

echo "4/5 Foundry prompt agents (needs the Foundry User role on the account)..."
python3 "$HERE/agents/prompt_agents.py" "$ENDPOINT" "https://$APIM.azure-api.net"

echo "5/5 Foundry hosted agent (azd, code deploy into the existing project)..."
PROJECT_ID="$(az resource show -g "$RG" --subscription "$SUB" --namespace Microsoft.CognitiveServices --resource-type projects --parent "accounts/$FDY" -n "$PROJ" --query id -o tsv)"
(
  cd "$HERE/agents/hosted/orders-hosted-agent"
  export AZURE_DEV_USER_AGENT=microsoft_foundry_skill
  azd env select lab 2>/dev/null || azd env new lab --no-prompt
  for kv in "AZURE_SUBSCRIPTION_ID=$SUB" "AZURE_RESOURCE_GROUP=$RG" "AZURE_LOCATION=$LOC" "AZURE_AI_ACCOUNT_NAME=$FDY" \
            "AZURE_AI_PROJECT_NAME=$PROJ" "AZURE_AI_PROJECT_ID=$PROJECT_ID" "FOUNDRY_PROJECT_ENDPOINT=$ENDPOINT" \
            "USE_EXISTING_AI_PROJECT=true" "AZD_AGENT_SKIP_ACR=true" "AZD_FOUNDRY_ACR_MODE=none" \
            "AZURE_TENANT_ID=$(az account show --subscription "$SUB" --query tenantId -o tsv)"; do
    azd env set "${kv%%=*}" "${kv#*=}"
  done
  azd deploy --no-prompt
)

echo "Lab ready. Next: lab/traffic.sh $SUB $RG"
