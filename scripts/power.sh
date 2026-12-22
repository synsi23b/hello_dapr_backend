#!/usr/bin/env bash
set -euo pipefail

# Stop or start all hello-dapr Azure Container Apps to save cost and block wake-ups.
#   stop:  sets min_replicas=0 (max_replicas=1, ARM minimum) on all 5 apps and disables external ingress on public apps
#   start: re-enables external ingress on public apps and restores normal replica bounds
#
# Usage:
#   ./scripts/power.sh stop
#   ./scripts/power.sh start

ACTION="${1:-}"
if [[ "$ACTION" != "stop" && "$ACTION" != "start" ]]; then
  echo "Usage: $0 <stop|start>" >&2
  exit 1
fi

RG_NAME="$(terraform -chdir=terraform/base output -raw resource_group_name)"

ALL_APPS=(
  ca-checkpoint-receiver
  ca-time-tracker
  ca-worktype-mirror
  ca-ledger-chaos
  ca-nginx
)

SUBSCRIBER_APPS=(
  ca-checkpoint-receiver
  ca-worktype-mirror
)

if [[ "$ACTION" == "stop" ]]; then
  echo "==> Disabling external ingress on public apps"
  az containerapp ingress disable --resource-group "$RG_NAME" --name ca-nginx --output none
  az containerapp ingress disable --resource-group "$RG_NAME" --name ca-checkpoint-receiver --output none

  for app in "${ALL_APPS[@]}"; do
    echo "==> Scaling ${app} to 0/1 replicas"
    az containerapp update \
      --resource-group "$RG_NAME" \
      --name "$app" \
      --min-replicas 0 \
      --max-replicas 1 \
      --output none
  done
  echo "==> All Container Apps stopped (min_replicas=0, public ingress disabled)."
else
  for app in "${ALL_APPS[@]}"; do
    min_r=0
    for sub in "${SUBSCRIBER_APPS[@]}"; do
      if [[ "$app" == "$sub" ]]; then
        min_r=1
      fi
    done
    echo "==> Restoring ${app} to ${min_r}/1 replicas"
    az containerapp update \
      --resource-group "$RG_NAME" \
      --name "$app" \
      --min-replicas "$min_r" \
      --max-replicas 1 \
      --output none
  done

  echo "==> Re-enabling external ingress on public apps"
  az containerapp ingress enable --resource-group "$RG_NAME" --name ca-nginx --type external --target-port 80 --transport auto --output none
  az containerapp ingress enable --resource-group "$RG_NAME" --name ca-checkpoint-receiver --type external --target-port 8000 --transport auto --output none
  echo "==> All Container Apps started."
fi
