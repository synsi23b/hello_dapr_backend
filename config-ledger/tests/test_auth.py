from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.auth import AuthenticatedActor, Authenticator, require_roles  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "dev_token", Path(__file__).resolve().parents[2] / "scripts" / "dev-token.py"
)
assert _spec and _spec.loader
_dev_token = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_dev_token)
mint_dev_token = _dev_token.mint_dev_token
class TestJwtAuth(unittest.TestCase):
    def test_dev_token_verifies_and_extracts_actor(self) -> None:
        secret = "test-secret-key-at-least-32-bytes!!"
        token = mint_dev_token(
            actor="alice@example.com",
            secret=secret,
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
            ttl_seconds=300,
        )
        auth = Authenticator(
            mode="local",
            dev_secret=secret,
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
        )
        identity = auth.authenticate(token)
        self.assertEqual(identity, AuthenticatedActor(actor="alice@example.com", roles=()))

    def test_expired_or_wrong_secret_rejected(self) -> None:
        token = mint_dev_token(
            actor="alice@example.com",
            secret="secret-a-32-bytes-long-minimum!!",
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
            ttl_seconds=-10,
        )
        auth = Authenticator(
            mode="local",
            dev_secret="secret-a-32-bytes-long-minimum!!",
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
        )
        with self.assertRaises(HTTPException) as ctx:
            auth.authenticate(token)
        self.assertEqual(ctx.exception.status_code, 401)

        bad_sig_auth = Authenticator(
            mode="local",
            dev_secret="secret-b-32-bytes-long-minimum!!",
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
        )
        with self.assertRaises(HTTPException):
            bad_sig_auth.authenticate(token)

    def test_roles_claim_extracted_and_require_roles_enforced(self) -> None:
        secret = "test-secret-key-at-least-32-bytes!!"
        token = mint_dev_token(
            actor="alice@example.com",
            secret=secret,
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
            ttl_seconds=300,
            roles=["Config.Admin", "Config.Reader"],
        )
        auth = Authenticator(
            mode="local",
            dev_secret=secret,
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
        )
        identity = auth.authenticate(token)
        self.assertEqual(identity.actor, "alice@example.com")
        self.assertEqual(identity.roles, ("Config.Admin", "Config.Reader"))

        checker_ok = require_roles("Config.Admin")
        self.assertEqual(checker_ok(identity), identity)

        checker_denied = require_roles("Config.Writer")
        with self.assertRaises(HTTPException) as ctx:
            checker_denied(identity)
        self.assertEqual(ctx.exception.status_code, 403)


if __name__ == "__main__":
    unittest.main()
