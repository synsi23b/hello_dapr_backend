# Hello Dapr — Azure Terraform Setup & Operations Manual

## Architecture (4 local-state stacks)

| Stack | Lifecycle | Approx. idle cost | What it creates |
| --- | --- | --- | --- |
| `terraform/base/` | Permanent | ~$0/mo | `rg-hello-dapr-base`, `rg-hello-dapr-identities`, Storage Account (`checkpoints`, `incidents`, `receiver-state`, `dapr-state`), Key Vault (no keys), 5 user-assigned managed identities |
| `terraform/cae/` | Permanent | $0/mo | `cae-hello-dapr-base` (Consumption-only, no Log Analytics), `statestore` Dapr component (`state.azure.blobstorage` via `id-ca-ledger-chaos`) |
| `terraform/apps/` | Permanent | $0/mo when stopped | All 5 Container Apps (`ca-checkpoint-receiver`, `ca-time-tracker`, `ca-worktype-mirror`, `ca-ledger-chaos`, `ca-nginx`) pulling custom images from a public registry |
| `terraform/servicebus/` | Ephemeral | ~$10/mo when up, $0 destroyed | Azure Service Bus Standard namespace, `ledger-entries` topic, `pubsub` Dapr component (`pubsub.azure.servicebus.topics` via `id-dapr-pubsub`) |

No `azurerm_role_assignment` or `azurerm_key_vault_key` resources are managed by Terraform — you apply RBAC and upload signing keys yourself.

## Prerequisites (on your PC)

- `terraform` (`>= 1.5`), `az` CLI (`az login`), `jq`, and `docker` (`docker login ghcr.io`)
- An Entra ID App Registration (`ENTRA_CLIENT_ID`) if using `auth_mode = "entra"`

---

## Step 1 — Deploy `terraform/base/`

```bash
cd terraform/base
cp terraform.tfvars.example terraform.tfvars   # set subscription_id & location
terraform init
terraform apply
cd ../..
```

## Step 2 — Apply manual RBAC assignments

Run once after `terraform/base/`. Scoping `Azure Service Bus Data Owner` to `rg-hello-dapr-base` means destroying and re-creating `terraform/servicebus/` later keeps that RBAC assignment intact.

```bash
SUB_ID="$(az account show --query id -o tsv)"
RG="$(terraform -chdir=terraform/base output -raw resource_group_name)"
ST="$(terraform -chdir=terraform/base output -raw storage_account_name)"
KV="$(terraform -chdir=terraform/base output -raw key_vault_name)"

RG_SCOPE="/subscriptions/${SUB_ID}/resourceGroups/${RG}"
ST_SCOPE="${RG_SCOPE}/providers/Microsoft.Storage/storageAccounts/${ST}"
DAPR_STATE_SCOPE="${ST_SCOPE}/blobServices/default/containers/dapr-state"
KV_SCOPE="${RG_SCOPE}/providers/Microsoft.KeyVault/vaults/${KV}"

ID_PUBSUB="$(terraform -chdir=terraform/base output -json identities | jq -r '.dapr_pubsub.principal_id')"
ID_CKPT="$(terraform -chdir=terraform/base output -json identities | jq -r '.checkpoint_receiver.principal_id')"
ID_TT="$(terraform -chdir=terraform/base output -json identities | jq -r '.time_tracker.principal_id')"
ID_MIRROR="$(terraform -chdir=terraform/base output -json identities | jq -r '.worktype_mirror.principal_id')"
ID_CHAOS="$(terraform -chdir=terraform/base output -json identities | jq -r '.ledger_chaos.principal_id')"

# Service Bus (RG scope so destroy/recreate of terraform/servicebus keeps RBAC)
az role assignment create --assignee-object-id "$ID_PUBSUB" --assignee-principal-type ServicePrincipal --role "Azure Service Bus Data Owner" --scope "$RG_SCOPE"

# Storage Account
az role assignment create --assignee-object-id "$ID_CKPT"  --assignee-principal-type ServicePrincipal --role "Storage Blob Data Contributor" --scope "$ST_SCOPE"
az role assignment create --assignee-object-id "$ID_CHAOS" --assignee-principal-type ServicePrincipal --role "Storage Blob Data Contributor" --scope "$DAPR_STATE_SCOPE"

# Key Vault
az role assignment create --assignee-object-id "$ID_CKPT"   --assignee-principal-type ServicePrincipal --role "Key Vault Reader"      --scope "$KV_SCOPE"
az role assignment create --assignee-object-id "$ID_MIRROR" --assignee-principal-type ServicePrincipal --role "Key Vault Reader"      --scope "$KV_SCOPE"
az role assignment create --assignee-object-id "$ID_TT"     --assignee-principal-type ServicePrincipal --role "Key Vault Crypto User" --scope "$KV_SCOPE"
az role assignment create --assignee-object-id "$ID_CHAOS"  --assignee-principal-type ServicePrincipal --role "Key Vault Crypto User" --scope "$KV_SCOPE"

# Your own user (to create/upload the signing key in Step 3)
MY_OID="$(az ad signed-in-user show --query id -o tsv)"
az role assignment create --assignee-object-id "$MY_OID" --assignee-principal-type User --role "Key Vault Crypto Officer" --scope "$KV_SCOPE"
```

## Step 3 — Create/upload signing key in Key Vault

```bash
KV="$(terraform -chdir=terraform/base output -raw key_vault_name)"

az keyvault key create \
  --vault-name "$KV" \
  --name time-tracker-signing \
  --kty EC \
  --curve P-256 \
  --ops sign verify

# Save this versioned key ID for allowlist_json in Step 6:
az keyvault key show --vault-name "$KV" --name time-tracker-signing --query key.kid -o tsv
```

## Step 4 — Deploy `terraform/cae/`

```bash
cd terraform/cae
cp terraform.tfvars.example terraform.tfvars   # set subscription_id
terraform init
terraform apply
cd ../..
```

## Step 5 — Push container images to your public registry

Run before `terraform/apps/` so the initial `:latest` tags exist. Ensure packages are set to **Public** in GHCR so ACA can pull them without registry credentials.

```bash
docker login ghcr.io
REGISTRY_PREFIX=ghcr.io/<your-org> ./scripts/push-and-update.sh all latest
```

## Step 6 — Deploy `terraform/servicebus/`

Deploy Service Bus **before** `terraform/apps/` so Dapr sidecars load the `pubsub` component on first replica startup.

```bash
cd terraform/servicebus
cp terraform.tfvars.example terraform.tfvars   # set subscription_id
terraform init
terraform apply
cd ../..
```

## Step 7 — Deploy `terraform/apps/`

Edit `terraform/apps/terraform.tfvars` with:
- `subscription_id`, `entra_client_id`, `registry_prefix` (e.g. `ghcr.io/<your-org>`)
- Optional `entra_scope` for the dashboard SPA login button (defaults to `api://<entra_client_id>/access_as_user`). To use interactive Entra ID sign-in in the dashboard, register `https://<ca-nginx-fqdn>/` as a **Single-page application (SPA)** Redirect URI on your Entra App Registration with `accessTokenAcceptedVersion: 2` and an exposed API scope.
- `mongo_uri` from your **MongoDB Atlas M0 free tier** cluster (allow `0.0.0.0/0` in Atlas Network Access so ACA Consumption outbound IPs can connect) and `mongo_db` (default `hello_dapr`)
- `allowlist_json` with the versioned key ID from Step 3 (otherwise `ca-checkpoint-receiver` and `ca-worktype-mirror` reject all events from `time-tracker`)
- Do **not** set `APP_API_TOKEN` or `DAPR_LEDGER_INSECURE_DEV` in ACA — Azure Container Apps automatically generates and injects `APP_API_TOKEN` per revision and configures `daprd` to send `dapr-api-token`, keeping all fail-closed checks on.

```bash
cd terraform/apps
cp terraform.tfvars.example terraform.tfvars
terraform init
terraform apply
cd ../..
```

---

## Day-to-day operations

| Task | Command |
| --- | --- |
| Stop apps + Service Bus billing (~$10/mo → $0) | `./scripts/power.sh stop && terraform -chdir=terraform/servicebus destroy` |
| Start Service Bus + apps (Service Bus **first** so Dapr loads `pubsub`) | `terraform -chdir=terraform/servicebus apply && ./scripts/power.sh start` |
| Push & roll out a single service update | `REGISTRY_PREFIX=ghcr.io/<your-org> ./scripts/push-and-update.sh time-tracker` |
| Check public URLs | `terraform -chdir=terraform/apps output` |
