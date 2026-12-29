#!/usr/bin/env bash
# Deploy the test lab: three classic API Management instances (dev, uat, prod), Foundry models and agents,
# REST backends, and callers on Container Apps, App Service and VMs.
# LAB ONLY: this writes to the subscription you pass. The assessment tool itself never writes.
# Usage: lab/deploy.sh <subscription-id> [resource-group] [region] [second-region]
set -euo pipefail

SUB="${1:?subscription id required}"
RG="${2:-rg-apimassess-lab}"
LOC="${3:-uaenorth}"
WEB="${4:-$LOC}"   # region for App Service and VMs, when the first one has no quota for them
HERE="$(cd "$(dirname "$0")" && pwd)"
dep() { az deployment group create --subscription "$SUB" -g "$RG" "$@" -o none; }

az group create --subscription "$SUB" -n "$RG" -l "$LOC" --tags purpose=apim-assessment-lab -o none

# Public CA certificate only (no private key), for the "CA certificate in global list" scenario.
TMP="$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/k.pem" -out "$TMP/c.pem" -days 365 -subj "/CN=Contoso Lab Root CA" 2>/dev/null
openssl x509 -in "$TMP/c.pem" -outform der -out "$TMP/c.der"
CA="$(base64 < "$TMP/c.der" | tr -d '\n')"
rm -rf "$TMP"

echo "1/6 Base: Foundry, network, three API Management instances (30-60 minutes)..."
dep -n base -f "$HERE/infra/base.bicep" -p caCertificateBase64="$CA"
OUT="$(az deployment group show --subscription "$SUB" -g "$RG" -n base --query properties.outputs -o json)"
FDY="$(jq -r .foundryName.value <<<"$OUT")"; PROJ="$(jq -r .projectName.value <<<"$OUT")"
KV="$(jq -r .kvName.value <<<"$OUT")"; APPI="$(jq -r .appiName.value <<<"$OUT")"; CAE="$(jq -r .acaEnvName.value <<<"$OUT")"
name_of() { jq -r --arg e "$1" '.apims.value[]|select(.env==$e).name' <<<"$OUT"; }
APIM="$(name_of prod)"; DEV="$(name_of dev)"

echo "2/6 REST backends (App Service and Container App)..."
dep -n backends -f "$HERE/infra/backends.bicep" -p acaEnvName="$CAE" webLocation="$WEB"
BE="$(az deployment group show --subscription "$SUB" -g "$RG" -n backends --query properties.outputs -o json)"

echo "3/6 APIs, policies, products and keys on each instance..."
for E in dev uat prod; do
  ONLY_DEV=false; [ "$E" = dev ] && ONLY_DEV=true   # self-hosted gateway (Developer or Premium only) and one extra API
  dep -n "scenarios-$E" -f "$HERE/infra/scenarios.bicep" -p apimName="$(name_of "$E")" foundryName="$FDY" kvName="$KV" appiName="$APPI" selfHostedGateway="$ONLY_DEV"
  dep -n "ecosystem-$E" -f "$HERE/infra/ecosystem.bicep" -p apimName="$(name_of "$E")" \
    shipmentsHost="$(jq -r .shipmentsHost.value <<<"$BE")" inventoryHost="$(jq -r .inventoryHost.value <<<"$BE")" betaApi="$ONLY_DEV"
done

echo "4/6 Consumers: Foundry connections, Container Apps, App Service and VMs..."
dep -n consumers -f "$HERE/infra/consumers.bicep" \
  -p foundryName="$FDY" projectName="$PROJ" acaEnvName="$CAE" apimName="$APIM"
KEYDIR="$(mktemp -d)"; ssh-keygen -q -t rsa -b 3072 -N "" -f "$KEYDIR/k"   # required to create the VMs, then thrown away
dep -n callers -f "$HERE/infra/callers.bicep" -p planId="$(jq -r .planId.value <<<"$BE")" webLocation="$WEB" location="$WEB" \
  prodApim="$APIM" devApim="$DEV" sshPublicKey="$(cat "$KEYDIR/k.pub")"
rm -rf "$KEYDIR"
ENDPOINT="$(az deployment group show --subscription "$SUB" -g "$RG" -n consumers --query properties.outputs.projectEndpoint.value -o tsv)"

echo "5/6 Foundry prompt agents (needs the Foundry User role on the account)..."
python3 "$HERE/agents/prompt_agents.py" "$ENDPOINT" "https://$APIM.azure-api.net" "$SUB"

echo "6/6 Foundry hosted agent (azd, code deploy into the existing project)..."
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
