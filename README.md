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


## Local dev JWT & Entra ID auth

`config-ledger` requires `Authorization: Bearer <token>` on `/configs*` and extracts the ledger **Actor** from the verified token claims.

- **Local dev (`AUTH_MODE=local`, default)**: mint a token with:
  ```bash
  ./scripts/dev-token.py --actor alice@example.com
  ```
  Paste it into the split-pane UI's **Bearer JWT** field (or Swagger UI's **Authorize** button).
- **Azure Entra ID (`AUTH_MODE=entra`)**: set `AUTH_MODE=entra`, `ENTRA_TENANT_ID`, and `ENTRA_CLIENT_ID`.
## Switch to Azure Key Vault signing

Set `SIGNER_BACKEND=azure`, `AZURE_KEY_VAULT_URL`, and `AZURE_KEY_VAULT_KEY_NAME` (along with `DefaultAzureCredential` environment variables) before starting `config-ledger`.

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

On every `GET /configs` and `GET /configs/{key}/history`, `config-ledger` replays the full chain from `v1` and flags:

- **Value / Notes / Actor / Timestamp mutation** → `entry_hash_mismatch` + `signature_invalid` (and `schema_violation` if Pydantic constraints are broken).
- **Broken chain (`prev_hash` altered)** → `prev_hash_mismatch` + `entry_hash_mismatch` + `signature_invalid`.
- **Deleted or skipped versions** → `version_gap:expected_X_got_Y` (and `prev_hash_mismatch` on the following entry).
- **Forged signature or wrong key** → `signature_invalid` / `key_id_mismatch`.

> **Trust boundary**: anyone with direct MongoDB write access can mutate documents, which `config-ledger` immediately detects; with `SIGNER_BACKEND=azure`, the signing private key never leaves Azure Key Vault, so a database attacker cannot forge valid signatures for modified entries.
