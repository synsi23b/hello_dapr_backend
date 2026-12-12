# Conventions

- **Imports & Typing**: Every module starts with `from __future__ import annotations`. Explicit parameter and return type annotations on functions/methods; `Protocol` for structural interfaces (`Signer`, `EventPublisher`, `KeyResolver`, `CheckpointStorage`); `Generic[TConfig]` (`TConfig = TypeVar("TConfig", bound=BaseModel)`) for typed ledger/model containers.
- **Module Pathing in Tests**: `*/tests/*.py` prepend their service root (`config-ledger/` or `ledger-checkpoint/`) to `sys.path` and use `# noqa: E402` on `from app.*` imports.
- **Canonical Hashing & Signing**: Canonicalize `entry` (`app_id`, `ledger_id`, `ledger_module_version`, `stream_key`, `version`, `actor`, `notes`, `timestamp`, `prev_hash`, `payload`) via RFC 8785 (`app.jcs.canonicalize`) before SHA-256 and `ES256` P1363 `(r || s)` signing. Normalize timestamps to UTC ISO-8601 with trailing `Z`.
- **FastAPI Lifecycle**: Manage MongoDB/Blob/Dapr/signing clients in `@asynccontextmanager async def lifespan(app: FastAPI)` and read from `request.app.state` in route handlers.
- **Dapr Integration**: Call Dapr sidecar over HTTP (`httpx.AsyncClient` to `http://localhost:3500/v1.0/...`) and return `{"status": "SUCCESS" | "RETRY" | "DROP"}` from pub/sub handlers.
- **Tests**: Stdlib `unittest.TestCase` / `unittest.IsolatedAsyncioTestCase` with in-memory fakes (`InMemoryCollection`, `FakeDB`, `RecordingPublisher`, `InMemoryCheckpointStorage`) — no external MongoDB/Redis/Azurite required for unit tests.
