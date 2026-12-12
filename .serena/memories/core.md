# hello_dapr_backend

Tamper-evident, append-only configuration ledger with Dapr Service Invocation, Pub/Sub, and State Management.

## Source Map

- `config-ledger/app/`: FastAPI service (`:8001` direct, `/api/config/*` via Dapr). Owns `TypedLedger[TConfig]`, `LedgerFactory`, MongoDB `rs0` transactions, `ES256` signing (`LocalSigner` / `AzureKeyVaultSigner`), JWT auth (`AUTH_MODE=local|entra`), and `ConfigChanged` publishing via Dapr Pub/Sub.
- `config-ledger/tests/`: `unittest` / `IsolatedAsyncioTestCase` unit tests using in-memory Mongo/publisher fakes (no live Mongo/Dapr required).
- `ledger-chaos/app/`: FastAPI service (`:8002` direct, `/api/chaos/*` via Dapr). Subscribes to `ConfigChanged` (`/dapr/subscribe` -> `/events/config-changed`) and performs reversible direct MongoDB mutations backed by Dapr State Management (Redis) snapshots.
- `nginx/`: Serves split-pane SPA (`nginx/html/index.html`) on `:8080` and proxies `/api/config/*` and `/api/chaos/*` through Dapr sidecars (`/v1.0/invoke/...`).
- `dapr/components/`: Dapr Redis components (`pubsub.yaml`, `statestore.yaml`).
- `scripts/dev-token.py`: Mints local HS256 dev JWTs for `AUTH_MODE=local`.
- `docs/adr/`: Architecture decision records (e.g. `0001-mongodb-ledger-dapr-redis-split.md`).

## Project-Wide Invariants

- Domain ledger lives in MongoDB (`rs0` replica set, collection `app_config_ledger`, unique compound index `(key, version)`). Dapr Pub/Sub and State Management live in Redis; never couple Dapr components to MongoDB.
- `config-ledger` replays full per-key chain from `v1` on `GET /configs` and `GET /configs/{key}/history` to detect value, `prev_hash`, version-gap, key-id, or signature tampering.
- `ConfigChanged` is published only after the MongoDB transaction commits; `409 Conflict` (`ConcurrentWriteError`) aborts without publishing.
- Auth is enforced on `/configs*` via Bearer JWT (`Authorization` header) extracting the ledger `actor`.

## Reference Map

- Language, container base images, Dapr/DB versions, and Python dependencies: `mem:tech_stack`
- Local run, dev JWT minting, test execution, and Darwin shell notes: `mem:suggested_commands`
- Code style, typing, Pydantic/Protocol patterns, and test conventions: `mem:conventions`
- Verification commands required before declaring a coding task done: `mem:task_completion`
