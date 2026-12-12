# hello_dapr_backend

Tamper-evident, append-only microservice audit ledgers with Dapr Service Invocation, Pub/Sub, State Management, and an independent WORM Checkpoint Receiver.

## Source Map

- `config-ledger/app/`: FastAPI service (`:8001` direct, `/api/config/*` via Dapr). Owns `TypedLedger[TConfig]`, RFC 8785 (JCS) canonical hashing (`jcs.py`), MongoDB `rs0` transactions, `ES256` signing (`LocalSigner` with optional `.pub.pem` export / `AzureKeyVaultSigner`), JWT auth (`AUTH_MODE=local|entra|easyauth`), and `LedgerEntryAppendedEvent` publishing on `ledger-entries`.
- `config-ledger/tests/`: `unittest` / `IsolatedAsyncioTestCase` unit tests using in-memory Mongo/publisher fakes (no live Mongo/Dapr required).
- `ledger-chaos/app/`: FastAPI service (`:8002` direct, `/api/chaos/*` via Dapr). Subscribes to `ledger-entries` (`/dapr/subscribe` routing rules filtered to `config-ledger` / `app_config_ledger` -> `/events/ledger-entries`) and performs reversible direct MongoDB mutations backed by Dapr State Management (Redis) snapshots.
- `ledger-checkpoint/app/`: Independent WORM Checkpoint Receiver (`:8003` direct). Subscribes to all events on `ledger-entries`, verifies JCS SHA-256 + `ES256` signatures + per-`app_id` allowlist (`LocalPemKeyResolver` locally, `AzureKeyVaultKeyResolver` in Azure), writes immutable checkpoints (`checkpoints/{app_id}/{ledger_id}/{stream_key}/{version:010d}.json` with `If-None-Match: *`) and ETag-guarded cursors + incidents (`receiver-state/`), returns Dapr `RETRY` on version gaps, halts compromised streams, and serves JWT-protected read-only inspection APIs (`/metrics`, `/checkpoints/*`, `/incidents`) with zero MongoDB access.
- `ledger-checkpoint/tests/`: `unittest` / `IsolatedAsyncioTestCase` unit tests covering JCS vectors, processor state machine, crash recovery, allowlists, and FastAPI routes.
- `nginx/`: Serves split-pane SPA (`nginx/html/index.html`) on `:8080` and proxies `/api/config/*` and `/api/chaos/*` through Dapr sidecars (`/v1.0/invoke/...`).
- `dapr/components/`: Dapr Redis components (`pubsub.yaml`, `statestore.yaml`) and `resiliency.yaml` (exponential `ledgerGapRetry`).
- `dapr/azure-templates/`: Production Azure Service Bus Standard (`pubsub-servicebus.yaml`) and `allowlist.example.json` templates.
- `scripts/dev-token.py`: Mints local HS256 dev JWTs for `AUTH_MODE=local`.
- `GLOSSARY.md` & `docs/adr/`: Domain glossary and ADRs (`0001`, `0002`, `0003`).

## Project-Wide Invariants

- Domain ledgers live in MongoDB (`rs0` replica set, collection `app_config_ledger`, unique compound index `(key, version)`). Dapr Pub/Sub and State Management live in Redis locally (Azure Service Bus Standard on Azure); `ledger-checkpoint` owns a separate Azurite/Azure Blob Storage account with zero MongoDB access and subscribe-only Dapr access.
- All ledger producers canonicalize `entry` (`app_id`, `ledger_id`, `ledger_module_version`, `stream_key`, `version`, `actor`, `notes`, `timestamp`, `prev_hash`, `payload`) via RFC 8785 (JCS), set `event_id = entry_hash`, and publish `LedgerEntryAppendedEvent` to unified topic `ledger-entries`.
- `LedgerEntryAppended` is published only after the MongoDB transaction commits; `409 Conflict` (`ConcurrentWriteError`) aborts without publishing.
- Auth (`AUTH_MODE=local|entra|easyauth`) is enforced on `config-ledger` `/configs*` and `ledger-checkpoint` `/metrics`, `/checkpoints/*`, and `/incidents`.

## Reference Map

- Language, container base images, Dapr/DB versions, and Python dependencies: `mem:tech_stack`
- Local run, dev JWT minting, test execution, and Darwin shell notes: `mem:suggested_commands`
- Code style, typing, Pydantic/Protocol patterns, and test conventions: `mem:conventions`
- Verification commands required before declaring a coding task done: `mem:task_completion`
