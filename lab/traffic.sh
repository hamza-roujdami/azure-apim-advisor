#!/usr/bin/env bash
# Send test traffic through the lab instances so usage data looks real:
# normal calls, model calls, a 429 burst and some 5xx errors.
# LAB ONLY: reads lab subscription keys to call the lab gateways.
# Usage: lab/traffic.sh <subscription-id> [resource-group] [rounds]
set -euo pipefail

SUB="${1:?subscription id required}"
RG="${2:-rg-apimassess-lab}"
ROUNDS="${3:-3}"
API_VER="2024-05-01"
DEPLOYMENT="gpt-4.1-mini"
CHAT='{"messages":[{"role":"user","content":"Say hello in five words."}],"max_tokens":20}'

key_for() { # instance subscription-name
  az rest --method post --url "https://management.azure.com/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.ApiManagement/service/$1/subscriptions/$2/listSecrets?api-version=$API_VER" --query primaryKey -o tsv
}
call() { # method url [header] [body]
  curl -s -o /dev/null -w "%{http_code}\n" -X "$1" "$2" ${3:+-H "$3"} -H "Content-Type: application/json" ${4:+-d "$4"}
}

TOKEN="$(az account get-access-token --subscription "$SUB" --resource https://cognitiveservices.azure.com --query accessToken -o tsv)"

for NAME in $(az apim list --subscription "$SUB" -g "$RG" --query "[].name" -o tsv); do
  GW="https://$NAME.azure-api.net"
  KEY="$(key_for "$NAME" team-a)"
  echo "== $NAME"
  for _ in $(seq "$ROUNDS"); do
    for _ in $(seq 10); do call GET "$GW/orders/orders" "Ocp-Apim-Subscription-Key: $KEY"; done | sort | uniq -c
    for _ in $(seq 25); do call GET "$GW/orders/orders" "Ocp-Apim-Subscription-Key: $KEY"; done | sort | uniq -c   # burst: 429 where rate limited
    case "$NAME" in
      *-prod-*)
        for _ in $(seq 5); do call POST "$GW/openai/deployments/$DEPLOYMENT/chat/completions?api-version=2024-10-21" "Authorization: Bearer $TOKEN" "$CHAT"; done | sort | uniq -c
        for _ in $(seq 3); do call POST "$GW/partner-llm/v1/chat/completions" "Authorization: Bearer $TOKEN" "$CHAT"; done | sort | uniq -c ;;
      *)
        for _ in $(seq 5); do call POST "$GW/openai/deployments/$DEPLOYMENT/chat/completions?api-version=2024-10-21" "api-key: $KEY" "$CHAT"; done | sort | uniq -c ;;
    esac
    case "$NAME" in
      *-dev-*)
        ALLKEY="$(key_for "$NAME" all-apis-key)"
        for _ in $(seq 5); do call GET "$GW/status/"; done | sort | uniq -c
        for _ in $(seq 3); do call POST "$GW/partner-llm/v1/chat/completions" "Ocp-Apim-Subscription-Key: $ALLKEY" "$CHAT"; done | sort | uniq -c ;;
    esac
    sleep 20
  done
done
echo "Done. Gateway logs reach Log Analytics after a few minutes."
