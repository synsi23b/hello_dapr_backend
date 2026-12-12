from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

from fastapi import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.auth import TokenVerifier, extract_actor  # noqa: E402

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
        verifier = TokenVerifier(
            mode="local",
            dev_secret=secret,
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
        )
        claims = verifier.verify(token)
        self.assertEqual(extract_actor(claims), "alice@example.com")

    def test_expired_or_wrong_secret_rejected(self) -> None:
        token = mint_dev_token(
            actor="alice@example.com",
            secret="secret-a-32-bytes-long-minimum!!",
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
            ttl_seconds=-10,
        )
        verifier = TokenVerifier(
            mode="local",
            dev_secret="secret-a-32-bytes-long-minimum!!",
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
        )
        with self.assertRaises(HTTPException) as ctx:
            verifier.verify(token)
        self.assertEqual(ctx.exception.status_code, 401)

        bad_sig_verifier = TokenVerifier(
            mode="local",
            dev_secret="secret-b-32-bytes-long-minimum!!",
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
        )
        with self.assertRaises(HTTPException):
            bad_sig_verifier.verify(token)


if __name__ == "__main__":
    unittest.main()
