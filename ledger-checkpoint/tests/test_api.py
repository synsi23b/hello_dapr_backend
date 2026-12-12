from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from app.auth import Authenticator  # noqa: E402
from app.keys import AllowlistPolicy, LocalPemKeyResolver  # noqa: E402
from app.main import (  # noqa: E402
    dapr_subscribe,
    get_checkpoint_version,
    get_metrics,
    get_stream_cursor,
    health,
    list_incidents,
    on_ledger_entry,
)
from app.models import AllowlistConfig  # noqa: E402
from app.processor import CheckpointProcessor  # noqa: E402
from app.storage import InMemoryCheckpointStorage  # noqa: E402
from test_processor import _TestSigner  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "dev_token", Path(__file__).resolve().parents[2] / "scripts" / "dev-token.py"
)
assert _spec and _spec.loader
_dev_token = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_dev_token)
mint_dev_token = _dev_token.mint_dev_token


class TestCheckpointApi(unittest.TestCase):
    def _build_test_app(self, tmp: str) -> tuple[TestClient, _TestSigner, str]:
        signer = _TestSigner()
        Path(tmp, f"{signer.key_id}.pem").write_bytes(signer.pub_pem)
        storage = InMemoryCheckpointStorage()
        resolver = LocalPemKeyResolver(key_path=Path(tmp))
        processor = CheckpointProcessor(
            storage=storage,
            key_resolver=resolver,
            policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
        )
        secret = "test-secret-key-at-least-32-bytes!!"
        authenticator = Authenticator(mode="local", dev_secret=secret)

        test_app = FastAPI()
        test_app.state.pubsub_name = "pubsub"
        test_app.state.ledger_topic = "ledger-entries"
        test_app.state.storage = storage
        test_app.state.processor = processor
        test_app.state.authenticator = authenticator

        test_app.get("/health")(health)
        test_app.get("/dapr/subscribe")(dapr_subscribe)
        test_app.post("/events/ledger-entries")(on_ledger_entry)
        test_app.get("/metrics")(get_metrics)
        test_app.get("/checkpoints/{app_id}/{ledger_id}/{stream_key}")(get_stream_cursor)
        test_app.get("/checkpoints/{app_id}/{ledger_id}/{stream_key}/{version}")(
            get_checkpoint_version
        )
        test_app.get("/incidents")(list_incidents)

        token = mint_dev_token(
            actor="auditor@example.com",
            secret=secret,
            audience="hello-dapr-backend",
            issuer="https://dev-local-issuer",
            ttl_seconds=300,
        )
        return TestClient(test_app), signer, token

    def test_health_subscribe_auth_and_event_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            client, signer, token = self._build_test_app(tmp)

            self.assertEqual(client.get("/health").status_code, 200)
            sub = client.get("/dapr/subscribe")
            self.assertEqual(sub.status_code, 200)
            self.assertEqual(sub.json()[0]["topic"], "ledger-entries")

            # Protected endpoints reject unauthenticated requests
            self.assertEqual(client.get("/metrics").status_code, 401)
            self.assertEqual(client.get("/incidents").status_code, 401)
            self.assertEqual(
                client.get("/checkpoints/config-ledger/app_config_ledger/rate-limits").status_code,
                401,
            )

            # CloudEvent ingestion: valid -> SUCCESS, gap -> RETRY, bad sig -> DROP
            e1 = signer.make_event(version=1)
            resp1 = client.post("/events/ledger-entries", json={"data": e1})
            self.assertEqual(resp1.json(), {"status": "SUCCESS"})

            e3 = signer.make_event(version=3, prev_hash="gap")
            resp_gap = client.post("/events/ledger-entries", json={"data": e3})
            self.assertEqual(resp_gap.json(), {"status": "RETRY"})

            bad = signer.make_event(stream_key="other", version=1)
            bad["signature"] = "AA=="
            resp_bad = client.post("/events/ledger-entries", json={"data": bad})
            self.assertEqual(resp_bad.json(), {"status": "DROP"})

            headers = {"Authorization": f"Bearer {token}"}
            cur_resp = client.get(
                "/checkpoints/config-ledger/app_config_ledger/rate-limits",
                headers=headers,
            )
            self.assertEqual(cur_resp.status_code, 200)
            self.assertEqual(cur_resp.json()["last_version"], 1)

            cp_resp = client.get(
                "/checkpoints/config-ledger/app_config_ledger/rate-limits/1",
                headers=headers,
            )
            self.assertEqual(cp_resp.status_code, 200)
            self.assertEqual(cp_resp.json()["entry"]["actor"], "alice@example.com")

            inc_resp = client.get("/incidents", headers=headers)
            self.assertEqual(inc_resp.status_code, 200)
            self.assertEqual(len(inc_resp.json()), 1)

            metrics_resp = client.get("/metrics", headers=headers)
            self.assertEqual(metrics_resp.status_code, 200)
            self.assertEqual(metrics_resp.json()["checkpoints_written"], 1)
            self.assertEqual(metrics_resp.json()["halted_streams"], 1)


if __name__ == "__main__":
    unittest.main()
