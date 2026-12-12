# Tech Stack

- **Language / Runtime**: Python `3.14` (`python:3.14-slim` in both service Dockerfiles).
- **Web Framework**: FastAPI `>=0.115.6`, Uvicorn (`uvicorn[standard]>=0.34.0`), Pydantic `>=2.10.4`.
- **Database**: MongoDB `9` (`mongo:9` with `--replSet rs0` for multi-document transactions), accessed via `motor>=3.6.0` (`AsyncIOMotorClient`).
- **Dapr**: `daprio/daprd:1.14.4` sidecars over HTTP (`DAPR_HTTP_URL=http://localhost:3500`) using `httpx>=0.28.1`; backed by Redis `7-alpine` (`pubsub.redis` v1, `state.redis` v1).
- **Auth & Crypto** (`config-ledger` only):
  - `pyjwt[crypto]>=2.10.1` (`HS256` local dev or `RS256` JWKS for Azure Entra ID).
  - `cryptography>=44.0.0` (ECDSA P-256 `ES256`, 64-byte IEEE P1363 `(r || s)` signatures).
  - `azure-identity>=1.19.0`, `azure-keyvault-keys>=4.10.0` (`SIGNER_BACKEND=azure`).
- **Gateway / UI**: `nginx` (`nginx/nginx.conf`) serving static SPA (`nginx/html/index.html`) and proxying to Dapr sidecars.
- **Packaging / Tests**: `pip` + `requirements.txt` per service; stdlib `unittest` (`IsolatedAsyncioTestCase`).
