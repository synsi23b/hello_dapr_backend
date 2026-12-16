# hello_dapr_backend

Tamper-evident, append-only time-tracking ledger built on [`dapr-ledger`](https://pypi.org/project/dapr-ledger/) (`0.2.0`), paired with two `time-tracker` replicas, a public-key-verifying in-memory `worktype-mirror` backend, the prebuilt GHCR WORM Checkpoint Receiver (`ghcr.io/synsi23b/dapr-ledger-checkpoint:0.2.0`) writing to Azurite Blob Storage over verified HTTPS with Lowkey Vault ES256 signing, and a live Witness, Mirror & Chaos Dashboard.

## Architecture & Services

- `cert-init` (`alpine/openssl`): one-shot initializer running [`scripts/cert-init.sh`](scripts/cert-init.sh) that idempotently generates a local dev Root CA (`dev-ca.crt` / `dev-ca.key`), a 730-day leaf TLS certificate (`dev.crt` / `dev.key` / `dev.p12`) covering `azurite` and `lowkey.vault.azure.net`, and a combined CA bundle (`ca-bundle.crt`) into gitignored `./.certs` (`/certs:ro` inside containers).
- `lowkey-vault` (`nagyesta/lowkey-vault:7.4.38-ubi10-minimal`, internal Docker network only, aliased as `lowkey.vault.azure.net`): local Azure Key Vault emulator over verified HTTPS (`:8443`) plus Azure Managed Identity token endpoint (`:8080/metadata/identity/oauth2/token`), so all services use `DefaultAzureCredential()` natively with zero local-only auth bypasses.
- `azurite` (`mcr.microsoft.com/azure-storage/azurite:latest`, internal Docker network only): local Azure Blob Storage emulator over verified HTTPS (`:10000`) persisting the `checkpoints`, `incidents`, and `receiver-state` containers in the `azurite_data` volume.
- `init-keys` (`python -m app.init_keys`): one-shot initializer that creates/fetches the `ES256` EC P-256 signing key (`time-tracker-signing`) in Key Vault (`AzureKeyVaultSigner` / `KeyClient`) and writes a strict `allowlist.json` authorizing `time-tracker` for both `work_types` and `verified_days` with its exact versioned Key Vault `key_id`.
- `time-tracker-1` (`:8001`) & `time-tracker-2` (`:8005`) (load-balanced at `/api/time-tracker/*`, or individually at `/api/time-tracker-1/*` and `/api/time-tracker-2/*`): two replicas of the Python + FastAPI service built on `dapr-ledger[mongo,fastapi,azure]==0.2.0` sharing MongoDB (`hello_dapr`), Redis Dapr Pub/Sub, `AzureKeyVaultSigner`, and `AzureKeyVaultKeyResolver`. Exposes two ledgers matching the `dapr-ledger` README:
  - `work_types` (`stream_key="type"`): `WorkType {type, label, color}` via `/work-types/*`
  - `verified_days` (`stream_key="user"`): `VerifiedDay {user, date (UTC 00:00:00Z datetime), entries: [(work_type, version, start_hour, end_hour), ...]}` via `/days/*`, plus `GET /days/condensed` (and `/days/{user}/condensed`) running a MongoDB aggregation pipeline to return the newest version per `(user, date)` while the WORM checkpointer retains every version.
- `worktype-mirror` (`:8004` direct / `/api/worktype-mirror/*` via Dapr): third backend with zero MongoDB or signing-key access. Subscribes to `ledger-entries`, enforces `allowlist.json`, verifies `work_types` events exclusively via `AzureKeyVaultKeyResolver` and `app_id == "time-tracker"`, and keeps the last-seen verified entry per `stream_key` in memory (`GET /work-types`, `GET /work-types/{key}`, `GET /rejected`).
- `ledger-checkpoint` (`:8003` direct / `/api/checkpoint/*` via Dapr): Prebuilt hardened distroless image `ghcr.io/synsi23b/dapr-ledger-checkpoint:0.2.0` running with `AzureBlobCheckpointStorage` (`CHECKPOINT_STORAGE_BACKEND=azure`), `AzureKeyVaultKeyResolver` (`KEY_RESOLVER_BACKEND=azure`), strict `ALLOWLIST_PATH`, and `APP_API_TOKEN` sidecar auth.
- `ledger-chaos` (`:8002` direct / `/api/chaos/*` via Dapr): subscribes to `ledger-entries` (`work_types` and `verified_days`), provides reversible MongoDB tampering/rollback endpoints, Dapr Pub/Sub protocol attacks (using `AzureKeyVaultSigner` for compromised-signer scenarios), and `POST /chaos/race` to coordinate simultaneous concurrent appends across `time-tracker-1` and `time-tracker-2`.
- `nginx` (`:8080`): Serves the Dashboard SPA and proxies `/api/time-tracker/*`, `/api/time-tracker-1/*`, `/api/time-tracker-2/*`, `/api/worktype-mirror/*`, `/api/chaos/*`, and `/api/checkpoint/*`.

## Run Locally

```bash
docker compose down -v
docker compose up -d --build --wait
```

- **Dashboard**: `http://localhost:8080`
- `time-tracker-1` Swagger docs: `http://localhost:8001/docs`
- `time-tracker-2` Swagger docs: `http://localhost:8005/docs`
- `worktype-mirror` Swagger docs: `http://localhost:8004/docs`
- `ledger-chaos` Swagger docs: `http://localhost:8002/docs`
- `ledger-checkpoint` Swagger docs: `http://localhost:8003/docs`

> `azurite` and `lowkey-vault` stay internal to the Docker Compose network (no host ports published). `docker compose down -v` resets MongoDB, Redis, Azurite blobs, and Lowkey Vault keys cleanly while reusing cached TLS certs in `./.certs` (delete `./.certs` too if you want to regenerate certificates).

### Known Azurite Limitation (WORM Immutability)

Azurite covers real HTTPS blob upload/download, container creation, `If-None-Match: *` checkpoint immutability checks, and ETag (`If-Match`) cursor concurrency. However, **Azurite does not support Azure Blob Immutability Policies, version-level WORM, or Legal Holds**—server-side WORM retention enforcement is only active against a real Azure Storage account with a locked immutability policy on the `checkpoints` container.

## Deploying to Real Azure

The application container images built from `./time-tracker`, `./worktype-mirror`, and `./ledger-chaos` (plus `ghcr.io/synsi23b/dapr-ledger-checkpoint:0.2.0`) contain no dev certificates, dummy credentials, or local-only TLS overrides. To deploy them to Azure (e.g., Azure Container Apps with Managed Identity):

1. Remove local emulator overrides (`IDENTITY_ENDPOINT`, `IDENTITY_HEADER`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `DAPR_LEDGER_INSECURE_DEV`) and the `./.certs` mount so `DefaultAzureCredential()` uses Managed Identity and the OS trust store.
2. Point `KEY_VAULT_URL`, `KEY_VAULT_ALLOWED_HOSTS`, and `KEY_VAULT_ALLOWED_KEY_NAMES` at your Azure Key Vault and update `allowlist.json` (or run `init-keys`) with the versioned Key Vault `key_id`s.
3. Configure `ledger-checkpoint` with `AZURE_STORAGE_ACCOUNT_URL=https://<account>.blob.core.windows.net` (instead of `AZURE_STORAGE_CONNECTION_STRING`), `AUTH_MODE=entra` (or `easyauth`), and a locked time-based WORM immutability policy on the `checkpoints` container.
4. Swap the Dapr Pub/Sub component to [`dapr/azure-templates/pubsub-servicebus.yaml`](dapr/azure-templates/pubsub-servicebus.yaml).

## Replica Race Coordination (`POST /chaos/race`)

`ledger-chaos` coordinates workers behind an `asyncio.Barrier` hitting both `time-tracker-1` and `time-tracker-2` simultaneously:

- **`simultaneous_conflict`**: Fires concurrent `POST /work-types/{stream_key}` or `POST /days/{stream_key}` across both replicas per round to trigger `ConcurrentWriteError` (`409 Conflict`) on losing replicas while preserving a valid contiguous chain.
- **`retry_storm`**: Hammers both replicas concurrently and retries immediately on `409 Conflict` until every worker completes its target writes, then verifies contiguity and agreement across MongoDB and both replicas.

## Chaos & Attack Scenarios

### 1. Checkpointer & Mirror Protocol Attacks (Dapr Pub/Sub &rarr; `ledger-entries`)
- `POST /chaos/attack/bad-signature`: flips 1 byte of the ES256 signature &rarr; `DROP` on both `ledger-checkpoint` (`signature_invalid`) and `worktype-mirror`.
- `POST /chaos/attack/untrusted-key`: signs with a rogue EC P-256 key &rarr; `DROP` on both (`unauthorized_key` / `unknown_signing_key`).
- `POST /chaos/attack/spoof-app`: claims `app_id=evil-app` &rarr; `DROP` on both (`unauthorized_app`).
- `POST /chaos/attack/version-gap`: publishes `v(N+2)` &rarr; `RETRY` (`gaps_deferred++`), then `version_gap_timeout` + `/readyz` `degraded` after `GAP_TIMEOUT_SECONDS` (`10s`).
- `POST /chaos/attack/fork`: uses the compromised local key to sign a conflicting payload at the latest version &rarr; `DROP` + `fork_detected` + **stream halted** (and rejected by `worktype-mirror`).
- `POST /chaos/attack/bad-prev-hash`: uses the compromised local key to sign `v(N+1)` with a bogus `prev_hash` &rarr; `DROP` + `prev_hash_mismatch` + **stream halted**.

### 2. Reversible MongoDB Attacks (Backed by Redis Dapr State Snapshots)
- `POST /chaos/tamper-value` / `POST /chaos/tamper-chain`: mutates MongoDB `payload`/`notes` or `prev_hash` (caught by `time-tracker` safe reads & `Re-verify All`).
- `POST /chaos/rollback`: deletes the latest entry from MongoDB; after `ATTESTATION_CLOCK_SKEW_SECONDS` (`3s`), triggering `POST /attest` (or waiting for the 15s background attestation) causes the checkpointer to record `rollback_detected` and **halt** the stream.
- `POST /chaos/revert`: restores mutated or rolled-back entries in MongoDB from the Redis snapshot.

## Reconciliation & Recovery CLI

When chaos attacks tamper with MongoDB, roll back entries, or halt a stream in `ledger-checkpoint`, use the built-in `reconcile` tool (`python -m app.reconcile_cli`) to inspect and repair the database from the WORM checkpoints in Azurite (`checkpoints` container):

### 1. Audit WORM checkpoints offline

Confirm the WORM checkpoint blobs in Azure Blob Storage / Azurite (`checkpoints` container) are intact using only public keys resolved from Key Vault / Lowkey Vault:

```bash
docker compose run --rm reconcile verify-worm
```

### 2. Inspect streams and see what is broken

Diff MongoDB against WORM checkpoints across all streams, or inspect a single stream:

```bash
docker compose run --rm reconcile check
docker compose run --rm reconcile check --ledger verified_days --stream alice
```

Look at `classification`, `cursor_status`, and `recommended_action` in the output (`none`, `restore_from_worm`, `cutover_new_epoch`, or `manual_investigation`).

### 3. Repair tampered or rolled-back entries in MongoDB

- **If MongoDB entries were tampered** (`producer_tamper_reasons` / `producer_corrupted`): replace the corrupted documents in MongoDB with the verified signed copies from WORM:

```bash
docker compose run --rm reconcile repair-tampered --ledger verified_days --stream alice --dry-run
docker compose run --rm reconcile repair-tampered --ledger verified_days --stream alice
```

- **If MongoDB entries were rolled back (deleted)** (`missing_in_producer_versions`): restore the missing versions from WORM:

```bash
docker compose run --rm reconcile restore --ledger verified_days --stream alice --dry-run
docker compose run --rm reconcile restore --ledger verified_days --stream alice
```

### 4. Resume WORM checkpointing for a halted stream (Epoch Cutover)

A **halted** stream (e.g. after `attack/fork`, `attack/bad-prev-hash`, or `rollback_detected`) stays frozen in `ledger-checkpoint` as permanent forensic evidence. Once MongoDB is repaired (and after rotating the signing key if a key was compromised), start a new epoch stream anchored to the last valid WORM checkpoint:

```bash
docker compose run --rm reconcile cutover \
  --ledger verified_days \
  --stream alice \
  --to alice-v2 \
  --actor ops@example.com \
  --notes "resume after chaos"
```

`cutover` writes `alice-v2` `v1` (including `epoch_cutover` metadata) to MongoDB and queues it in `dapr_ledger_outbox`. The running `time-tracker` outbox worker publishes it within ~5 seconds, and `ledger-checkpoint` marks `alice-v2` **ACTIVE**.

> **Clean dev reset:** To wipe everything and start fresh instead of recovering, run `docker compose down -v && docker compose up -d --build --wait`.

## Auth Modes

`time-tracker` and `ledger-checkpoint` share `dapr_ledger.reference.auth.Authenticator`:

- **Local dev default (`AUTH_MODE=insecure-headers`)**: the dashboard sends `X-MS-CLIENT-PRINCIPAL` (and `X-Actor` / `X-Roles` headers are also accepted).
- **Local HS256 JWT (`AUTH_MODE=local`)**: verifies HS256 Bearer tokens minted with `./scripts/dev-token.py`.
- **Azure (`AUTH_MODE=easyauth` or `AUTH_MODE=entra`)**: verifies ACA Easy Auth or Microsoft Entra RS256 Bearer tokens.

## Unit Tests

```bash
uv run --with "dapr-ledger[mongo,fastapi,azure]==0.2.0" python3 -m unittest discover -s time-tracker/tests -v
uv run --with "dapr-ledger[fastapi,azure]==0.2.0" python3 -m unittest discover -s worktype-mirror/tests -v
uv run --with "dapr-ledger[mongo,fastapi,azure]==0.2.0" python3 -m unittest discover -s ledger-chaos/tests -v
```
