from __future__ import annotations

import base64
import importlib.util
import json
import unittest
from pathlib import Path

from dapr_ledger.reference.auth import AuthenticatedActor, AuthenticationError, Authenticator

_spec = importlib.util.spec_from_file_location(
    "dev_token", Path(__file__).resolve().parents[2] / "scripts" / "dev-token.py"
)
assert _spec and _spec.loader
_dev_token = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_dev_token)
mint_dev_token = _dev_token.mint_dev_token


class TestDaprLedgerReferenceAuth(unittest.TestCase):
    def test_local_jwt_mode_verifies_and_rejects_bad_tokens(self) -> None:
        secret = "test-secret-key-at-least-32-bytes!!"
        token = mint_dev_token(
            actor="alice@example.com",
            secret=secret,
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
            ttl_seconds=300,
            roles=["TimeTracker.Admin", "TimeTracker.Reader"],
        )
        auth = Authenticator(
            mode="local",
            dev_secret=secret,
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
        )
        identity = auth.authenticate(token)
        self.assertEqual(
            identity,
            AuthenticatedActor(
                actor="alice@example.com", roles=("TimeTracker.Admin", "TimeTracker.Reader")
            ),
        )

        expired = mint_dev_token(
            actor="alice@example.com",
            secret=secret,
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
            ttl_seconds=-10,
        )
        with self.assertRaises(AuthenticationError):
            auth.authenticate(expired)

        wrong_secret = Authenticator(
            mode="local",
            dev_secret="different-secret-at-least-32-bytes!",
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
        )
        with self.assertRaises(AuthenticationError):
            wrong_secret.authenticate(token)

    def test_easyauth_and_insecure_headers_modes(self) -> None:
        principal_payload = {
            "auth_typ": "aad",
            "claims": [
                {"typ": "preferred_username", "val": "bob@example.com"},
                {"typ": "roles", "val": "TimeTracker.Admin"},
                {"typ": "roles", "val": "TimeTracker.Reader"},
            ],
        }
        encoded = base64.b64encode(json.dumps(principal_payload).encode("utf-8")).decode("ascii")

        easy_auth = Authenticator(mode="easyauth")
        identity = easy_auth.authenticate_headers({"X-MS-CLIENT-PRINCIPAL": encoded})
        self.assertEqual(
            identity,
            AuthenticatedActor(
                actor="bob@example.com", roles=("TimeTracker.Admin", "TimeTracker.Reader")
            ),
        )

        insecure = Authenticator(mode="insecure-headers")
        local_id = insecure.authenticate_headers(
            {"X-Actor": "carol@example.com", "X-Roles": "TimeTracker.Admin, TimeTracker.Reader"}
        )
        self.assertEqual(
            local_id,
            AuthenticatedActor(
                actor="carol@example.com", roles=("TimeTracker.Admin", "TimeTracker.Reader")
            ),
        )

        entra_strict = Authenticator(mode="entra", tenant_id="tenant-123", audience="client-123")
        with self.assertRaises(AuthenticationError):
            entra_strict.authenticate_headers({"X-MS-CLIENT-PRINCIPAL": encoded})

        entra_aca = Authenticator(
            mode="entra", tenant_id="tenant-123", audience="client-123", trust_easy_auth=True
        )
        self.assertEqual(entra_aca.authenticate_headers({"X-MS-CLIENT-PRINCIPAL": encoded}), identity)


if __name__ == "__main__":
    unittest.main()
