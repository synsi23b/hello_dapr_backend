# Conventions

- **Imports & Typing**: Every module starts with `from __future__ import annotations`. Explicit parameter and return type annotations on functions/methods; `Protocol` for structural interfaces (`Signer`, `EventPublisher`); `Generic[TConfig]` (`TConfig = TypeVar("TConfig", bound=BaseModel)`) for typed ledger/model containers.
- **Module Pathing in Tests**: `config-ledger/tests/*.py` prepend `config-ledger/` to `sys.path` and use `# noqa: E402` on `from app.*` imports.
- **Canonical Hashing & Signing**: Serialize `(key, version, value, notes, actor, timestamp, prev_hash)` via `json.dumps(..., sort_keys=True, separators=(",", ":"))` before SHA-256 and `ES256` P1363 `(r || s)` signing. Normalize timestamps to UTC ISO-8601.
- **FastAPI Lifecycle**: Manage MongoDB `AsyncIOMotorClient` and Dapr/signing clients in `@asynccontextmanager async def lifespan(app: FastAPI)` and store on `app.state`.
- **Dapr Integration**: Call Dapr sidecar over HTTP (`httpx.AsyncClient` to `http://localhost:3500/v1.0/...`) rather than coupling to Dapr Python SDK.
- **Tests**: Stdlib `unittest.TestCase` / `unittest.IsolatedAsyncioTestCase` with in-memory fakes (`InMemoryCollection`, `FakeDB`, `RecordingPublisher`) — no external MongoDB/Redis required for unit tests.
