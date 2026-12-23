#!/usr/bin/env bash
set -euo pipefail

# Build, push to a public container registry (e.g. ghcr.io/<org> or docker.io/<user>),
# and update the matching Azure Container App to pull the new image.
# Usage:
#   REGISTRY_PREFIX=ghcr.io/<org> ./scripts/push-and-update.sh <service> [tag]
#   service: time-tracker | worktype-mirror | ledger-chaos | nginx | all
#   tag:     image tag (default: git short SHA, or current UTC timestamp if not a git repo)

SERVICE="${1:-}"
TAG="${2:-$(git rev-parse --short HEAD 2>/dev/null || date -u +%Y%m%d%H%M%S)}"
REGISTRY_PREFIX="${REGISTRY_PREFIX:-}"

if [[ -z "$SERVICE" || -z "$REGISTRY_PREFIX" ]]; then
  echo "Usage: REGISTRY_PREFIX=ghcr.io/<org> $0 <time-tracker|worktype-mirror|ledger-chaos|nginx|all> [tag]" >&2
  exit 1
fi

RG_NAME="$(terraform -chdir=terraform/base output -raw resource_group_name)"

deploy_one() {
  local svc="$1"
  local context="./${svc}"
  local app_name="ca-${svc}"
  local image="${REGISTRY_PREFIX}/${svc}:${TAG}"

  local build_args=()
  if [[ "$svc" == "nginx" ]]; then
    build_args+=(
      --build-arg "NGINX_CONF=nginx.aca.conf"
      --build-arg "NGINX_DEST=/etc/nginx/templates/default.conf.template"
    )
  fi

  echo "==> Building ${image} (linux/amd64) from ${context}"
  docker build --platform linux/amd64 ${build_args[@]+"${build_args[@]}"} -t "$image" "$context"

  echo "==> Pushing ${image}"
  docker push "$image"

  if az containerapp show --resource-group "$RG_NAME" --name "$app_name" --output none 2>/dev/null; then
    echo "==> Updating Container App ${app_name} in ${RG_NAME}"
    az containerapp update \
      --resource-group "$RG_NAME" \
      --name "$app_name" \
      --image "$image" \
      --output none
    echo "==> Done: ${app_name} -> ${image}"
  else
    echo "==> Container App ${app_name} does not exist yet; image pushed only."
  fi
}

if [[ "$SERVICE" == "all" ]]; then
  for svc in time-tracker worktype-mirror ledger-chaos nginx; do
    deploy_one "$svc"
  done
else
  case "$SERVICE" in
    time-tracker|worktype-mirror|ledger-chaos|nginx)
      deploy_one "$SERVICE"
      ;;
    *)
      echo "Unknown service: ${SERVICE}" >&2
      exit 1
      ;;
  esac
fi
