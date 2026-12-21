#!/usr/bin/env bash
# Delete the whole lab resource group. Irreversible.
# Usage: lab/teardown.sh <subscription-id> [resource-group]
set -euo pipefail
SUB="${1:?subscription id required}"
RG="${2:-rg-apimassess-lab}"
read -r -p "Delete resource group $RG and everything in it? Type the name to confirm: " CONFIRM
[ "$CONFIRM" = "$RG" ] || { echo "Cancelled."; exit 1; }
az group delete --subscription "$SUB" -n "$RG" --yes --no-wait
echo "Deletion started. Key Vault is soft-deleted for 7 days; purge it if you redeploy with the same name."
