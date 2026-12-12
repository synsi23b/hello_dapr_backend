# Task Completion

Run after code changes before declaring a task complete:

1. Run `config-ledger` unit suite:
   `uv run --offline --with fastapi --with pydantic --with motor --with httpx --with cryptography --with pyjwt python3 -m unittest discover -s config-ledger/tests -v`
2. Run `ledger-checkpoint` unit suite:
   `uv run --offline --with fastapi --with pydantic --with httpx --with cryptography --with pyjwt python3 -m unittest discover -s ledger-checkpoint/tests -v`
3. If Dockerfiles, `docker-compose.yml`, `dapr/`, `nginx/`, or `ledger-chaos/` changed, verify YAML/JSON configs and container startup with Podman:
   `podman compose config` and `podman compose up -d --build`.
4. If memories were added/renamed/deleted, verify memory references.
