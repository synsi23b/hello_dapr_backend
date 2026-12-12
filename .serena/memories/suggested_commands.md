# Suggested Commands

## Run Stack Locally

- Start all services (MongoDB `rs0`, Redis, Azurite, `config-ledger` + Dapr, `ledger-chaos` + Dapr, `ledger-checkpoint` + Dapr, `nginx`):
  `podman compose up -d --build`
- Endpoints:
  - Split-pane UI (via Dapr): `http://localhost:8080`
  - `config-ledger` Swagger (direct): `http://localhost:8001/docs`
  - `ledger-chaos` Swagger (direct): `http://localhost:8002/docs`
  - `ledger-checkpoint` Swagger (direct): `http://localhost:8003/docs`

## Auth Token (Local Dev)

- Mint HS256 Bearer JWT (`AUTH_MODE=local`, default):
  `./scripts/dev-token.py --actor alice@example.com`

## Tests

- Run `config-ledger` unit tests:
  `uv run --offline --with fastapi --with pydantic --with motor --with httpx --with cryptography --with pyjwt python3 -m unittest discover -s config-ledger/tests -v`
- Run `ledger-checkpoint` unit tests:
  `uv run --offline --with fastapi --with pydantic --with httpx --with cryptography --with pyjwt python3 -m unittest discover -s ledger-checkpoint/tests -v`

## Darwin Notes

- Default macOS BSD `sed -i` requires an empty backup suffix (`sed -i "" ...`), and `grep` lacks `-P` (use `rg` if installed).
