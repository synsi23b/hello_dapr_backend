from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

from dapr_ledger import (
    AllowlistPolicy,
    CheckpointReceiver,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry
from dapr_ledger.testing import InMemoryCheckpointStorage

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.main import (  # noqa: E402
    build_bad_prev_hash_event,
    build_bad_signature_event,
    build_fork_event,
    build_spoof_app_event,
    build_untrusted_key_event,
    build_version_gap_event,
    sign_entry_event,
)


class TestChaosAttacksAgainstCheckpointer(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.signer = LocalSigner(
            root / "config-ledger.pem",
            public_key_export_path=root / "public" / "config-ledger.pub.pem",
        )
        self.policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "config-ledger": AppAllowlistEntry(
                        ledgers=["app_config_ledger"],
                        key_ids=[self.signer.key_id],
                    )
                },
                expected_start_versions={"config-ledger/app_config_ledger/*": 1},
                allow_all_local=False,
            )
        )
        self.receiver = CheckpointReceiver(
            storage=InMemoryCheckpointStorage(),
            key_resolver=LocalPemKeyResolver(key_path=root / "public"),
            policy=self.policy,
            attestation_clock_skew_seconds=3.0,
            gap_timeout_seconds=10.0,
        )

        # Seed valid v1 on "checkout"
        self.v1_event = await sign_entry_event(
            app_id="config-ledger",
            ledger_id="app_config_ledger",
            stream_key="checkout",
            version=1,
            prev_hash=None,
            payload={"key": "checkout", "enabled": True, "maintenance_mode": False},
            actor="alice@example.com",
            notes="initial rollout",
            signer=self.signer,
        )
        seed_res = await self.receiver.handle_event(self.v1_event.model_dump(mode="json"))
        self.assertEqual(seed_res.action, "SUCCESS")
        self.latest_doc = {
            "version": 1,
            "entry_hash": self.v1_event.entry_hash,
            "prev_hash": None,
            "payload": self.v1_event.entry.payload,
        }

    async def asyncTearDown(self) -> None:
        self._tmp.cleanup()

    async def test_non_halting_attacks_drop_with_incident_and_keep_stream_active(self) -> None:
        bad_sig = await build_bad_signature_event(
            app_id="config-ledger",
            ledger_id="app_config_ledger",
            stream_key="checkout",
            latest_doc=self.latest_doc,
            signer=self.signer,
        )
        r_sig = await self.receiver.handle_event(bad_sig.model_dump(mode="json"))
        self.assertEqual(r_sig.action, "DROP")
        self.assertIsNotNone(r_sig.incident)
        self.assertFalse(r_sig.incident.halted)
        self.assertIn("signature_invalid", r_sig.incident.reason)

        untrusted = await build_untrusted_key_event(
            app_id="config-ledger",
            ledger_id="app_config_ledger",
            stream_key="checkout",
            latest_doc=self.latest_doc,
        )
        r_key = await self.receiver.handle_event(untrusted.model_dump(mode="json"))
        self.assertEqual(r_key.action, "DROP")
        self.assertIsNotNone(r_key.incident)
        self.assertFalse(r_key.incident.halted)
        self.assertIn("unauthorized_key", r_key.incident.reason)

        spoof = await build_spoof_app_event(
            spoofed_app_id="evil-app",
            ledger_id="app_config_ledger",
            stream_key="checkout",
            latest_doc=self.latest_doc,
            signer=self.signer,
        )
        r_spoof = await self.receiver.handle_event(spoof.model_dump(mode="json"))
        self.assertEqual(r_spoof.action, "DROP")
        self.assertIsNotNone(r_spoof.incident)
        self.assertFalse(r_spoof.incident.halted)
        self.assertIn("unauthorized_app", r_spoof.incident.reason)

        cursor = await self.receiver.get_cursor("config-ledger", "app_config_ledger", "checkout")
        self.assertIsNotNone(cursor)
        self.assertEqual(cursor.status, "active")

    async def test_version_gap_defers_for_retry(self) -> None:
        gap = await build_version_gap_event(
            app_id="config-ledger",
            ledger_id="app_config_ledger",
            stream_key="checkout",
            latest_doc=self.latest_doc,
            skip=2,
            signer=self.signer,
        )
        res = await self.receiver.handle_event(gap.model_dump(mode="json"))
        self.assertEqual(res.action, "RETRY")
        metrics = await self.receiver.get_metrics()
        self.assertEqual(metrics.gaps_deferred, 1)

    async def test_signed_fork_halts_stream(self) -> None:
        fork = await build_fork_event(
            app_id="config-ledger",
            ledger_id="app_config_ledger",
            stream_key="checkout",
            latest_doc=self.latest_doc,
            signer=self.signer,
        )
        res = await self.receiver.handle_event(fork.model_dump(mode="json"))
        self.assertEqual(res.action, "DROP")
        self.assertIsNotNone(res.incident)
        self.assertTrue(res.incident.halted)
        self.assertIn("fork_detected", res.incident.reason)

        cursor = await self.receiver.get_cursor("config-ledger", "app_config_ledger", "checkout")
        self.assertIsNotNone(cursor)
        self.assertEqual(cursor.status, "halted")

    async def test_bad_prev_hash_halts_stream(self) -> None:
        bad_prev = await build_bad_prev_hash_event(
            app_id="config-ledger",
            ledger_id="app_config_ledger",
            stream_key="checkout",
            latest_doc=self.latest_doc,
            signer=self.signer,
        )
        res = await self.receiver.handle_event(bad_prev.model_dump(mode="json"))
        self.assertEqual(res.action, "DROP")
        self.assertIsNotNone(res.incident)
        self.assertTrue(res.incident.halted)
        self.assertIn("prev_hash_mismatch", res.incident.reason)

        cursor = await self.receiver.get_cursor("config-ledger", "app_config_ledger", "checkout")
        self.assertIsNotNone(cursor)
        self.assertEqual(cursor.status, "halted")


if __name__ == "__main__":
    unittest.main()
