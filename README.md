# hello_dapr_backend

Tamper-evident, append-only configuration ledger with Dapr Service Invocation, Pub/Sub, and State Management.

## Services

- `config-ledger` (`:8001` direct / `/api/config/*` via Dapr): Python + FastAPI service owning typed Pydantic configuration ledgers in MongoDB, hash-chaining (`prev_hash`), `ES256` signing (`LocalSigner` or `AzureKeyVaultSigner`), and `ConfigChanged` publishing via Dapr Pub/Sub.
- `ledger-chaos` (`:8002` direct / `/api/chaos/*` via Dapr): Python + FastAPI service subscribing to `ConfigChanged` via Dapr Pub/Sub and exposing reversible ledger-tampering endpoints backed by Dapr State Management (Redis).
- `nginx` (`:8080`): Serves the split-pane SPA and proxies `/api/config/*` and `/api/chaos/*` through each backend's Dapr sidecar (`/v1.0/invoke/...`).

## Run locally

```bash
docker compose up --build
```

- Split-pane UI (via Dapr Service Invocation): `http://localhost:8080`
- `config-ledger` Swagger docs (direct HTTP): `http://localhost:8001/docs`
- `ledger-chaos` Swagger docs (direct HTTP): `http://localhost:8002/docs`


## Auth Modes (Local, ACA Easy Auth, AKS Entra ID)

`config-ledger` extracts the ledger **Actor** and app registration **roles** on `/configs*`:

- **Local dev (`AUTH_MODE=local`, default)**: the split-pane UI sends a spoofed `X-MS-CLIENT-PRINCIPAL` header from its **Actor** and **Roles** fields (no token minting needed). `X-Actor` / `X-Roles` headers and HS256 Bearer tokens (`./scripts/dev-token.py --actor alice@example.com --role Config.Admin`) are also accepted.
- **ACA Easy Auth (`AUTH_MODE=easyauth`)**: trusts `X-MS-CLIENT-PRINCIPAL` injected by Azure Container Apps ingress.
- **AKS / direct Entra ID (`AUTH_MODE=entra`)**: verifies `Authorization: Bearer <token>` against Entra JWKS (`ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`). Set `TRUST_EASY_AUTH=true` to also accept `X-MS-CLIENT-PRINCIPAL` when running behind ACA.

## Azure Setup (Existing ACA + Key Vault)

Assuming your Azure Container Apps environment is already running and you need to provision and connect the signing key in Azure Key Vault:

1. **Create an EC P-256 (`ES256`) key in Key Vault** (note: `AzureKeyVaultSigner` uses Key Vault **Keys**, not Certificates):
   ```bash
   az keyvault key create \
     --vault-name <your-kv-name> \
     --name <your-key-name> \
     --kty EC --curve P-256
   ```
2. **Grant the ACA app's Managed Identity access** (RBAC-enabled Key Vault):
   - Assign **Key Vault Crypto User** (for `sign`/`verify` + key metadata) on the Key Vault scope to the `config-ledger` Container App's system- or user-assigned Managed Identity.
3. **Configure `config-ledger` environment variables** in ACA:
   - `SIGNER_BACKEND=azure`
   - `AZURE_KEY_VAULT_URL=https://<your-kv-name>.vault.azure.net/`
   - `AZURE_KEY_VAULT_KEY_NAME=<your-key-name>`
   - `AUTH_MODE=easyauth` (if ACA Easy Auth is enabled) or `AUTH_MODE=entra` + `ENTRA_TENANT_ID` + `ENTRA_CLIENT_ID`
## Ledger Mechanics, Signing & Proof of Security

### Append-Only Hash Chain & Transactions

- Each **Config Key** maintains its own append-only chain of `LedgerEntry` documents in MongoDB (`v1` has `prev_hash = null`; `v(n)` sets `prev_hash` to `v(n-1).entry_hash`).
- Appends run inside a **MongoDB replica-set (`rs0`) transaction** backed by a unique compound index `(key, version)`. Parallel writes to the same key collide and abort cleanly with `HTTP 409 Conflict` before any `ConfigChanged` event is published.
- Every entry binds the **Actor** (extracted from the verified Bearer JWT) and required **Notes** directly into the signed payload.

### Canonical Hashing & ES256 Signing

1. `config-ledger` serializes `(key, version, value, notes, actor, timestamp, prev_hash)` as canonical JSON (`sort_keys=True, separators=(",", ":")`) and computes its SHA-256 digest (`entry_hash`).
2. The 32-byte digest is signed with **ECDSA P-256 (`ES256`)** producing a 64-byte IEEE P1363 `(r || s)` signature:
   - **Local (`SIGNER_BACKEND=local`)**: `LocalSigner` auto-generates and persists a P-256 PEM keypair at `/data/keys/signing_key.pem`.
   - **Cloud (`SIGNER_BACKEND=azure`)**: `AzureKeyVaultSigner` delegates signing and verification to Azure Key Vault `CryptographyClient` using `DefaultAzureCredential`.
3. Each `LedgerEntry` stores `key_id`, `algorithm`, and `signature` so verification is bound to the exact signing key.

### What Tampering Is Detected (Proof of Security)

On `GET /configs/verify` and `GET /configs/{key}/verify` (triggered via **Re-verify** in the UI), `config-ledger` replays the full chain from `v1` and flags:

- **Value / Notes / Actor / Timestamp mutation** → `entry_hash_mismatch` + `signature_invalid` (and `schema_violation` if Pydantic constraints are broken).
- **Broken chain (`prev_hash` altered)** → `prev_hash_mismatch` + `entry_hash_mismatch` + `signature_invalid`.
- **Deleted or skipped versions** → `version_gap:expected_X_got_Y` (and `prev_hash_mismatch` on the following entry).
- **Forged signature or wrong key** → `signature_invalid` / `key_id_mismatch`.

> **Trust boundary**: anyone with direct MongoDB write access can mutate documents, which `config-ledger` immediately detects; with `SIGNER_BACKEND=azure`, the signing private key never leaves Azure Key Vault, so a database attacker cannot forge valid signatures for modified entries.
