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
