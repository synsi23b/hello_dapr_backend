# hello_dapr_backend

Tamper-evident, append-only time-tracking ledger built on [`dapr-ledger`](https://pypi.org/project/dapr-ledger/) (`0.2.0`), paired with two `time-tracker` replicas, a public-key-verifying in-memory `worktype-mirror` backend, the prebuilt GHCR WORM Checkpoint Receiver (`ghcr.io/synsi23b/dapr-ledger-checkpoint:0.2.0`) writing to `./checkpoints`, and a live Witness, Mirror & Chaos Dashboard.

## Architecture & Services

- `init-keys` (`python -m app.init_keys`): one-shot initializer that generates the local ECDSA P-256 (`ES256`) signing keypair (`/data/keys/time-tracker.pem`), exports the public PEM (`/data/public-keys/time-tracker.pub.pem`), writes a strict `allowlist.json` authorizing `time-tracker` for both `work_types` and `verified_days`, and prepares `./checkpoints` (`/data/checkpoint-store`) for the non-root checkpointer container (`uid 65532`).
- `time-tracker-1` (`:8001`) & `time-tracker-2` (`:8005`) (load-balanced at `/api/time-tracker/*`, or individually at `/api/time-tracker-1/*` and `/api/time-tracker-2/*`): two replicas of the Python + FastAPI service built on `dapr-ledger[mongo,fastapi]==0.2.0` sharing MongoDB (`hello_dapr`) and Redis Dapr Pub/Sub. Exposes two ledgers matching the `dapr-ledger` README:
  - `work_types` (`stream_key="type"`): `WorkType {type, label, color}` via `/work-types/*`
  - `verified_days` (`stream_key="user"`): `VerifiedDay {user, date (UTC 00:00:00Z datetime), entries: [(work_type, version, start_hour, end_hour), ...]}` via `/days/*`, plus `GET /days/condensed` (and `/days/{user}/condensed`) running a MongoDB aggregation pipeline to return the newest version per `(user, date)` while the WORM checkpointer retains every version.
- `worktype-mirror` (`:8004` direct / `/api/worktype-mirror/*` via Dapr): third backend with zero MongoDB or private-key access. Subscribes to `ledger-entries`, verifies `work_types` events exclusively against `time-tracker`'s exported ES256 public key (`/data/public-keys/time-tracker.pub.pem`) and `app_id == "time-tracker"`, and keeps the last-seen verified entry per `stream_key` in memory (`GET /work-types`, `GET /work-types/{key}`, `GET /rejected`).
- `ledger-checkpoint` (`:8003` direct / `/api/checkpoint/*` via Dapr): Prebuilt hardened distroless image `ghcr.io/synsi23b/dapr-ledger-checkpoint:0.2.0` running with `FileCheckpointStorage` (`CHECKPOINT_STORAGE_BACKEND=file`) bound to `./checkpoints`, `LocalPemKeyResolver`, strict `ALLOWLIST_PATH`, and `APP_API_TOKEN` sidecar auth. Inspect `./checkpoints/checkpoints.jsonl`, `./checkpoints/incidents.jsonl`, and `./checkpoints/cursors/` directly on the host.
- `ledger-chaos` (`:8002` direct / `/api/chaos/*` via Dapr): subscribes to `ledger-entries` (`work_types` and `verified_days`), provides reversible MongoDB tampering/rollback endpoints, Dapr Pub/Sub protocol attacks, and `POST /chaos/race` to coordinate simultaneous concurrent appends across `time-tracker-1` and `time-tracker-2`.
- `nginx` (`:8080`): Serves the Dashboard SPA and proxies `/api/time-tracker/*`, `/api/time-tracker-1/*`, `/api/time-tracker-2/*`, `/api/worktype-mirror/*`, `/api/chaos/*`, and `/api/checkpoint/*`.

## Run Locally

```bash
docker compose down -v && rm -rf checkpoints/*
docker compose up --build
```

- **Dashboard**: `http://localhost:8080`
- `time-tracker-1` Swagger docs: `http://localhost:8001/docs`
- `time-tracker-2` Swagger docs: `http://localhost:8005/docs`
- `worktype-mirror` Swagger docs: `http://localhost:8004/docs`
- `ledger-chaos` Swagger docs: `http://localhost:8002/docs`
- `ledger-checkpoint` Swagger docs: `http://localhost:8003/docs`

> Because `./checkpoints` is bind-mounted on the host, `docker compose down -v` does not clear WORM checkpoint files. Run `rm -rf checkpoints/*` (which preserves `.gitkeep`) when resetting the stack from scratch.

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

## Auth Modes

`time-tracker` and `ledger-checkpoint` share `dapr_ledger.reference.auth.Authenticator`:

- **Local dev default (`AUTH_MODE=insecure-headers`)**: the dashboard sends `X-MS-CLIENT-PRINCIPAL` (and `X-Actor` / `X-Roles` headers are also accepted).
- **Local HS256 JWT (`AUTH_MODE=local`)**: verifies HS256 Bearer tokens minted with `./scripts/dev-token.py`.
- **Azure (`AUTH_MODE=easyauth` or `AUTH_MODE=entra`)**: verifies ACA Easy Auth or Microsoft Entra RS256 Bearer tokens.

## Unit Tests

```bash
uv run --with "dapr-ledger[mongo,fastapi]==0.2.0" python3 -m unittest discover -s time-tracker/tests -v
uv run --with "dapr-ledger[fastapi]==0.2.0" python3 -m unittest discover -s worktype-mirror/tests -v
uv run --with "dapr-ledger[mongo,fastapi]==0.2.0" python3 -m unittest discover -s ledger-chaos/tests -v
```
