#!/usr/bin/env bash
# Deploy the test lab: shared services, three classic APIM instances (Developer tier) and the scenarios.
# LAB ONLY: this writes to the subscription you pass. The assessment tool itself never writes.
# Usage: lab/deploy.sh <subscription-id> [resource-group] [region]
set -euo pipefail

SUB="${1:?subscription id required}"
RG="${2:-rg-apimassess-lab}"
LOC="${3:-swedencentral}"
HERE="$(cd "$(dirname "$0")" && pwd)"

az group create --subscription "$SUB" -n "$RG" -l "$LOC" --tags purpose=apim-assessment-lab -o none

# Public CA certificate only (no private key), for the "CA certificate in global list" scenario.
TMP="$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$TMP/k.pem" -out "$TMP/c.pem" -days 365 -subj "/CN=Contoso Lab Root CA" 2>/dev/null
openssl x509 -in "$TMP/c.pem" -outform der -out "$TMP/c.der"
CA="$(base64 < "$TMP/c.der" | tr -d '\n')"
rm -rf "$TMP"

echo "Deploying base (APIM classic takes 30-60 minutes)..."
az deployment group create --subscription "$SUB" -g "$RG" -n base -f "$HERE/infra/base.bicep" \
  -p caCertificateBase64="$CA" -o none

OUT="$(az deployment group show --subscription "$SUB" -g "$RG" -n base --query properties.outputs -o json)"
AI="$(jq -r .aiName.value <<<"$OUT")"
KV="$(jq -r .kvName.value <<<"$OUT")"
APPI="$(jq -r '.appiId.value | split("/") | last' <<<"$OUT")"

for i in 0 1 2; do
  NAME="$(jq -r ".apimNames.value[$i]" <<<"$OUT")"
  ENV="$(sed -E 's/^apim-[a-z]+-([a-z]+)-.*/\1/' <<<"$NAME")"
  echo "Configuring $ENV scenarios on $NAME..."
  az deployment group create --subscription "$SUB" -g "$RG" -n "scenarios-$ENV" -f "$HERE/infra/scenarios.bicep" \
    -p env="$ENV" apimName="$NAME" aiName="$AI" kvName="$KV" appiName="$APPI" -o none &
done
wait
echo "Lab ready. Next: lab/traffic.sh $SUB $RG"
