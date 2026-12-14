from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

import httpx2
from dapr_ledger import LocalPemKeyResolver, LocalSigner
from dapr_ledger.models import AllowlistConfig
from dapr_ledger.reference.auth import Authenticator
from dapr_ledger.testing import InMemoryLedgerStorage

# Allow importing app.* from config-ledger/
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.init_keys import init_local_keys  # noqa: E402
from app.main import create_app  # noqa: E402


class RecordingPublisher:
    def __init__(self) -> None:
        self.events: list[tuple[str, Any]] = []

    async def publish(self, topic: str, event: Any) -> None:
        self.events.append((topic, event))


class TestInitKeysAndConfigLedgerApp(unittest.IsolatedAsyncioTestCase):
    async def test_init_local_keys_creates_keypair_and_strict_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key_path = root / "keys" / "config-ledger.pem"
            pub_path = root / "public" / "config-ledger.pub.pem"
            allowlist_path = root / "config" / "allowlist.json"
            checkpoint_dir = root / "checkpoints"

            result = init_local_keys(
                key_path=key_path,
                public_key_path=pub_path,
                allowlist_path=allowlist_path,
                checkpoint_dir=checkpoint_dir,
            )

            self.assertTrue(key_path.exists())
            self.assertTrue(pub_path.exists())
            self.assertTrue(allowlist_path.exists())
            self.assertTrue(checkpoint_dir.is_dir())

            cfg = AllowlistConfig.model_validate_json(allowlist_path.read_text(encoding="utf-8"))
            self.assertFalse(cfg.allow_all_local)
            self.assertIn("config-ledger", cfg.apps)
            self.assertEqual(cfg.apps["config-ledger"].ledgers, ["app_config_ledger"])
            self.assertEqual(cfg.apps["config-ledger"].key_ids, [result["key_id"]])
            self.assertEqual(cfg.expected_start_versions, {"config-ledger/app_config_ledger/*": 1})

            # Idempotent second run preserves exact key_id
            result2 = init_local_keys(
                key_path=key_path,
                public_key_path=pub_path,
                allowlist_path=allowlist_path,
                checkpoint_dir=checkpoint_dir,
            )
            self.assertEqual(result["key_id"], result2["key_id"])

    async def test_append_verify_tamper_and_rollback_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key_path = root / "keys" / "config-ledger.pem"
            pub_path = root / "public" / "config-ledger.pub.pem"
            signer = LocalSigner(key_path, public_key_export_path=pub_path)
            resolver = LocalPemKeyResolver(key_path=pub_path.parent)
            storage = InMemoryLedgerStorage()
            publisher = RecordingPublisher()
            auth = Authenticator(mode="insecure-headers")

            app = create_app(
                storage=storage,
                signer=signer,
                key_resolver=resolver,
                publisher=publisher,
                authenticator=auth,
                background_worker=False,
            )

            headers = {"X-Actor": "alice@example.com", "X-Roles": "Config.Admin"}

            async with app.router.lifespan_context(app):
                transport = httpx2.ASGITransport(app=app)
                async with httpx2.AsyncClient(transport=transport, base_url="http://test") as client:
                    # Health endpoint
                    h_resp = await client.get("/health")
                    self.assertEqual(h_resp.status_code, 200)
                    self.assertEqual(h_resp.json()["key_id"], signer.key_id)

                    # Append v1 and v2
                    r1 = await client.post(
                        "/configs/checkout",
                        headers=headers,
                        json={
                            "notes": "initial rollout",
                            "value": {
                                "enabled": True,
                                "log_level": "INFO",
                                "max_retries": 3,
                                "rate_limit_rps": 100.0,
                                "maintenance_mode": False,
                            },
                        },
                    )
                    self.assertEqual(r1.status_code, 201, r1.text)
                    v1 = r1.json()
                    self.assertEqual(v1["version"], 1)
                    self.assertEqual(v1["stream_key"], "checkout")
                    self.assertEqual(v1["payload"]["key"], "checkout")

                    r2 = await client.post(
                        "/configs/checkout",
                        headers=headers,
                        json={
                            "notes": "enable debug",
                            "value": {
                                "enabled": True,
                                "log_level": "DEBUG",
                                "max_retries": 5,
                                "rate_limit_rps": 200.0,
                                "maintenance_mode": False,
                            },
                        },
                    )
                    self.assertEqual(r2.status_code, 201, r2.text)
                    self.assertEqual(len(publisher.events), 2)

                    # Safe read succeeds
                    latest = await client.get("/configs/checkout", headers=headers)
                    self.assertEqual(latest.status_code, 200)
                    self.assertEqual(latest.json()["version"], 2)

                    # Verify all succeeds
                    ver = await client.get("/configs/verify", headers=headers)
                    self.assertEqual(ver.status_code, 200)
                    self.assertEqual(ver.json()[0]["status"], "valid")

                    # Tamper v1 in underlying storage -> verify_all & get_history detect it
                    docs = storage._docs["app_config_ledger"]
                    saved_v1_notes = docs[0]["notes"]
                    docs[0]["notes"] = "HACKED"

                    ver_tampered = await client.get("/configs/verify", headers=headers)
                    self.assertEqual(ver_tampered.status_code, 200)
                    self.assertEqual(ver_tampered.json()[0]["status"], "tampered")

                    bad_hist = await client.get("/configs/checkout/history", headers=headers)
                    self.assertEqual(bad_hist.status_code, 409)

                    # Restore v1 and tamper v2 -> safe get_latest immediately returns 409
                    docs[0]["notes"] = saved_v1_notes
                    saved_v2_notes = docs[1]["notes"]
                    docs[1]["notes"] = "HACKED_V2"

                    bad_read = await client.get("/configs/checkout", headers=headers)
                    self.assertEqual(bad_read.status_code, 409)

                    # Restore v2, then simulate rollback by deleting v2 -> safe read & attest catch rollback
                    docs[1]["notes"] = saved_v2_notes
                    docs.pop()

                    rollback_read = await client.get("/configs/checkout", headers=headers)
                    self.assertEqual(rollback_read.status_code, 409)
                    self.assertTrue(rollback_read.json()["detail"]["rollback"])

                    attest_resp = await client.post("/configs/attest", headers=headers)
                    self.assertEqual(attest_resp.status_code, 200)
                    attest_data = attest_resp.json()
                    self.assertTrue(attest_data["rollback_detected_locally"])
                    self.assertTrue(
                        any("rollback" in reason for reason in attest_data["reasons"])
                    )
                    self.assertEqual(publisher.events[-1][1].event_type, "head_attestation")


if __name__ == "__main__":
    unittest.main()
