# Suggested Commands

## Run Stack Locally

- Start all services (MongoDB `rs0`, Redis, `config-ledger` + Dapr, `ledger-chaos` + Dapr, `nginx`):
  `docker compose up --build`
- Endpoints:
  - Split-pane UI (via Dapr): `http://localhost:8080`
  - `config-ledger` Swagger (direct): `http://localhost:8001/docs`
  - `ledger-chaos` Swagger (direct): `http://localhost:8002/docs`

## Auth Token (Local Dev)

- Mint HS256 Bearer JWT (`AUTH_MODE=local`, default):
  `./scripts/dev-token.py --actor alice@example.com`

## Tests

- Run `config-ledger` unit tests (from repo root or `config-ledger/`):
  `python3 -m unittest discover -s config-ledger/tests -v`
- Run single test file:
  `python3 -m unittest config-ledger/tests/test_ledger.py`
  `python3 -m unittest config-ledger/tests/test_auth.py`

## Darwin Notes

- Default macOS BSD `sed -i` requires an empty backup suffix (`sed -i "" ...`), and `grep` lacks `-P` (use `rg` if installed).
