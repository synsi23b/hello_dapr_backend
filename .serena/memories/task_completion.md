# Task Completion

Run after code changes before declaring a task complete:

1. Run `config-ledger` unit suite:
   `python3 -m unittest discover -s config-ledger/tests -v`
2. If Dockerfiles, `docker-compose.yml`, `dapr/components/`, `nginx/`, or `ledger-chaos/` changed, verify container build/startup if Docker is available:
   `docker compose config` (syntax/interpolation check) and `docker compose up --build` (integration).
3. If memories were added/renamed/deleted, verify memory references:
   `serena memories check`
