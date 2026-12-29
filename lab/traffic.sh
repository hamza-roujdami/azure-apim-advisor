#!/usr/bin/env bash
# Send test traffic through the lab gateway so usage and consumer data look real:
# Entra-authenticated and key-authenticated model calls, REST calls, a 429 burst, errors,
# and Foundry agents (prompt and hosted) calling through their connections.
# LAB ONLY: reads lab subscription keys to call the lab gateway.
# Usage: lab/traffic.sh <subscription-id> [resource-group] [rounds]
set -euo pipefail

SUB="${1:?subscription id required}"
RG="${2:-rg-apimassess-lab}"
ROUNDS="${3:-3}"
API_VER="2024-05-01"
CHAT='{"messages":[{"role":"user","content":"Say hello in five words."}],"max_tokens":20}'
MODEL_PATH="deployments/gpt-4.1-mini/chat/completions?api-version=2024-10-21"

NAME="$(az apim list --subscription "$SUB" -g "$RG" --query "[?tags.environment=='prod'].name | [0]" -o tsv)"
GW="https://$NAME.azure-api.net"
key_for() { az rest --method post --url "https://management.azure.com/subscriptions/$SUB/resourceGroups/$RG/providers/Microsoft.ApiManagement/service/$NAME/subscriptions/$1/listSecrets?api-version=$API_VER" --query primaryKey -o tsv; }
call() { curl -s -m 120 -o /dev/null -w "%{http_code}\n" -X "$1" "$2" ${3:+-H "$3"} -H "Content-Type: application/json" ${4:+-d "$4"} || true; }

TEAM="$(key_for team-a)"; LEGACY="$(key_for legacy-app)"; ALL="$(key_for all-apis-key)"
TOKEN="$(az account get-access-token --subscription "$SUB" --resource https://cognitiveservices.azure.com --query accessToken -o tsv)"
AITOKEN="$(az account get-access-token --subscription "$SUB" --resource https://ai.azure.com --query accessToken -o tsv)"
ENDPOINT="$(az deployment group show --subscription "$SUB" -g "$RG" -n consumers --query properties.outputs.projectEndpoint.value -o tsv 2>/dev/null || true)"
ASK='{"input":"In one sentence, what is the status of order ORD-1001?"'

echo "== $NAME"
for r in $(seq "$ROUNDS"); do
  echo "-- round $r"
  { for _ in $(seq 5); do call POST "$GW/openai/$MODEL_PATH" "Authorization: Bearer $TOKEN" "$CHAT"; done
    for _ in $(seq 5); do call POST "$GW/openai-team/$MODEL_PATH" "api-key: $TEAM" "$CHAT"; done
    for _ in $(seq 5); do call POST "$GW/openai-legacy/$MODEL_PATH" "api-key: $LEGACY" "$CHAT"; done
    for _ in $(seq 3); do call POST "$GW/partner-llm/v1/chat/completions" "Ocp-Apim-Subscription-Key: $ALL" "$CHAT"; done
    for _ in $(seq 25); do call GET "$GW/orders/orders" "Ocp-Apim-Subscription-Key: $LEGACY"; done   # burst: 429 after 10
    for _ in $(seq 5); do call GET "$GW/status/"; done
    for _ in $(seq 3); do call GET "$GW/invoices/invoices" "Ocp-Apim-Subscription-Key: $LEGACY"; done
  } | sort | uniq -c
  if [ -n "$ENDPOINT" ]; then
    { for A in support-agent legacy-agent faq-agent; do
        call POST "$ENDPOINT/openai/v1/responses" "Authorization: Bearer $AITOKEN" "$ASK,\"agent_reference\":{\"type\":\"agent_reference\",\"name\":\"$A\"}}"
      done
      call POST "$ENDPOINT/agents/orders-hosted-agent/endpoint/protocols/openai/responses?api-version=v1" "Authorization: Bearer $AITOKEN" "$ASK}"
    } | sed 's/^/agents /' | sort | uniq -c
  fi
  sleep 20
done
echo "Done. Gateway logs reach Log Analytics after a few minutes."
