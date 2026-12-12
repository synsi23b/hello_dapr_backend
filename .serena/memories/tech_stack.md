# Tech Stack

- **Language / Runtime**: Python `3.14` (`python:3.14-slim` in service Dockerfiles).
- **Web Framework**: FastAPI `>=0.115.6`, Uvicorn (`uvicorn[standard]>=0.34.0`), Pydantic `>=2.10.4`.
- **Database & Storage**:
  - MongoDB `9` (`mongo:9` with `--replSet rs0` for multi-document transactions), accessed via `motor>=3.6.0` (`AsyncIOMotorClient`).
  - Azurite (`mcr.microsoft.com/azure-storage/azurite:latest`, port `10000`) locally / Azure Blob Storage (WORM `checkpoints` + mutable `receiver-state`) in Azure, accessed via `azure-storage-blob>=12.24.0`.
- **Dapr**: `daprio/daprd:1.14.4` sidecars over HTTP (`DAPR_HTTP_URL=http://localhost:3500`) using `httpx>=0.28.1`; backed locally by Redis `7-alpine` (`pubsub.redis` v1, `state.redis` v1) with `resiliency.yaml`, and Azure Service Bus Standard (`pubsub.azure.servicebus.topics`) in Azure.
- **Auth & Crypto**:
  - `pyjwt[crypto]>=2.10.1` (`HS256` local dev, `RS256` JWKS for Azure Entra ID, or ACA Easy Auth `X-MS-CLIENT-PRINCIPAL`).
  - `cryptography>=44.0.0` (ECDSA P-256 `ES256`, 64-byte IEEE P1363 `(r || s)` signatures over SHA-256 of RFC 8785 JCS bytes).
  - `azure-identity>=1.19.0`, `azure-keyvault-keys>=4.10.0` (`SIGNER_BACKEND=azure` / `KEY_RESOLVER_BACKEND=azure`).
- **Gateway / UI**: `nginx` (`nginx/nginx.conf`) serving static SPA (`nginx/html/index.html`) and proxying to Dapr sidecars.
- **Packaging / Tests**: `pip` + `requirements.txt` per service; stdlib `unittest` (`IsolatedAsyncioTestCase`).
