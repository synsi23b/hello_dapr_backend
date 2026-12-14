# hello_dapr_backend

Tamper-evident, append-only configuration ledger built on [`dapr-ledger`](https://pypi.org/project/dapr-ledger/) (`0.2.0`), paired with the prebuilt GHCR WORM Checkpoint Receiver (`ghcr.io/synsi23b/dapr-ledger-checkpoint:0.2.0`), local ES256 signing keys, and a live Checkpointer Witness & Chaos Dashboard.

## Architecture & Services

- `init-keys` (`python -m app.init_keys`): one-shot initializer that generates the local ECDSA P-256 (`ES256`) signing keypair (`/data/keys/config-ledger.pem`), exports the public PEM (`/data/public-keys/config-ledger.pub.pem`), writes a strict `allowlist.json`, and prepares `/data/checkpoint-store` for the non-root checkpointer container (`uid 65532`).
- `config-ledger` (`:8001` direct / `/api/config/*` via Dapr): Python + FastAPI service built on `dapr-ledger[mongo,fastapi]==0.2.0` (`MongoLedgerStorage`, `LocalSigner`, `LocalPemKeyResolver`, `LedgerRuntime`, and `dapr_ledger.reference.auth.Authenticator`). Appends signed `AppConfig` entries, drains unpublished outbox events, and periodically publishes signed `head_attestation` events to `ledger-entries`.
- `ledger-checkpoint` (`:8003` direct / `/api/checkpoint/*` via Dapr): Prebuilt hardened distroless image `ghcr.io/synsi23b/dapr-ledger-checkpoint:0.2.0` running with `FileCheckpointStorage` (`CHECKPOINT_STORAGE_BACKEND=file`), `LocalPemKeyResolver`, strict `ALLOWLIST_PATH`, and `APP_API_TOKEN` sidecar auth.
- `ledger-chaos` (`:8002` direct / `/api/chaos/*` via Dapr): Python + FastAPI chaos service subscribing to `ledger-entries` (`ledger_entry_appended` and `head_attestation` events) and exposing both reversible MongoDB tampering/rollback endpoints and Dapr Pub/Sub protocol attacks against the checkpointer.
- `nginx` (`:8080`): Serves the WORM Checkpointer Witness & Chaos Dashboard SPA and proxies `/api/config/*`, `/api/chaos/*`, and `/api/checkpoint/*` through each service's Dapr sidecar (`/v1.0/invoke/...`).

## Run Locally

```bash
docker compose down -v
docker compose up --build
```

- **Checkpointer Witness & Chaos Dashboard**: `http://localhost:8080`
- `config-ledger` Swagger docs: `http://localhost:8001/docs`
- `ledger-chaos` Swagger docs: `http://localhost:8002/docs`
- `ledger-checkpoint` Swagger docs: `http://localhost:8003/docs`

## Checkpointer Witness Dashboard

The top section of `http://localhost:8080` continuously polls the checkpointer (`2.5s` auto-refresh, toggleable) via Dapr service invocation:

- **Readiness & Metrics** (`/api/checkpoint/readyz`, `/api/checkpoint/metrics`): live `READY` / `DEGRADED` status pill and 8 KPI cards (total/active/halted streams, checkpoints written, security incidents, attestations verified, gaps/timeouts, duplicates accepted).
- **Stream Cursors** (`/api/checkpoint/checkpoints`): per-stream `ACTIVE` / `HALTED` state, `last_entry_hash`, `last_checkpoint_hash`, halt reason callout, and clickable version pills (`v1..vN`) to inspect immutable WORM `CheckpointRecord` blobs.
- **Security Incidents** (`/api/checkpoint/incidents`): live feed distinguishing non-halting `DROPPED` probes from `STREAM HALTED` integrity violations with expandable `raw_event` payloads.

## Chaos & Attack Scenarios

`ledger-chaos` provides two classes of attacks directly from the dashboard or API:

### 1. Checkpointer Protocol Attacks (Dapr Pub/Sub &rarr; `ledger-entries`)
- `POST /chaos/attack/bad-signature`: flips 1 byte of the ES256 signature &rarr; `DROP` + non-halting `signature_invalid` incident.
- `POST /chaos/attack/untrusted-key`: signs with a rogue EC P-256 key &rarr; `DROP` + non-halting `unauthorized_key` incident.
- `POST /chaos/attack/spoof-app`: claims `app_id=evil-app` &rarr; `DROP` + non-halting `unauthorized_app` incident.
- `POST /chaos/attack/version-gap`: publishes `v(N+2)` &rarr; `RETRY` (`gaps_deferred++`), then `version_gap_timeout` + `/readyz` `degraded` after `GAP_TIMEOUT_SECONDS` (`10s`).
- `POST /chaos/attack/fork`: uses the compromised local key to sign a conflicting payload at the latest version &rarr; `DROP` + `fork_detected` + **stream halted**.
- `POST /chaos/attack/bad-prev-hash`: uses the compromised local key to sign `v(N+1)` with a bogus `prev_hash` &rarr; `DROP` + `prev_hash_mismatch` + **stream halted**.

### 2. Reversible MongoDB Attacks (Backed by Redis Dapr State Snapshots)
- `POST /chaos/tamper-value` / `POST /chaos/tamper-chain`: mutates MongoDB `payload`/`notes` or `prev_hash` (caught by `config-ledger` safe reads & `Re-verify All`).
- `POST /chaos/rollback`: deletes the latest entry from MongoDB; after `ATTESTATION_CLOCK_SKEW_SECONDS` (`3s`), triggering `POST /configs/attest` (or waiting for the 15s background attestation) causes the checkpointer to record `rollback_detected` and **halt** the stream.
- `POST /chaos/revert`: restores mutated or rolled-back entries in MongoDB from the Redis snapshot.

## Auth Modes

`config-ledger` and `ledger-checkpoint` share `dapr_ledger.reference.auth.Authenticator`:

- **Local dev default (`AUTH_MODE=insecure-headers`)**: the dashboard sends `X-MS-CLIENT-PRINCIPAL` (and `X-Actor` / `X-Roles` headers are also accepted).
- **Local HS256 JWT (`AUTH_MODE=local`)**: verifies HS256 Bearer tokens minted with `./scripts/dev-token.py`.
- **Azure (`AUTH_MODE=easyauth` or `AUTH_MODE=entra`)**: verifies ACA Easy Auth or Microsoft Entra RS256 Bearer tokens.

## Unit Tests

```bash
python -m unittest discover -s config-ledger/tests -v
python -m unittest discover -s ledger-chaos/tests -v
```
