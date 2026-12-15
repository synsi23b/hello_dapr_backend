from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

import httpx2
from dapr_ledger import (
    AllowlistPolicy,
    CheckpointReceiver,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry
from dapr_ledger.reference.auth import Authenticator
from dapr_ledger.testing import InMemoryCheckpointStorage, InMemoryLedgerStorage

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.main import (  # noqa: E402
    build_bad_prev_hash_event,
    build_bad_signature_event,
    build_fork_event,
    build_spoof_app_event,
    build_untrusted_key_event,
    build_version_gap_event,
    create_app as create_chaos_app,
    sign_entry_event,
)


def _load_time_tracker_create_app():
    tt_main = Path(__file__).resolve().parents[2] / "time-tracker" / "app" / "main.py"
    tt_root = str(tt_main.parents[1])
    if tt_root not in sys.path:
        sys.path.insert(0, tt_root)
    # Clear cached `app` package if ledger-chaos's `app` was imported first
    saved_app = {k: v for k, v in sys.modules.items() if k == "app" or k.startswith("app.")}
    for k in list(saved_app):
        sys.modules.pop(k, None)
    try:
        spec = importlib.util.spec_from_file_location("tt_main", tt_main)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.create_app
    finally:
        for k in [k for k in sys.modules if k == "app" or k.startswith("app.")]:
            sys.modules.pop(k, None)
        sys.modules.update(saved_app)


class _Cursor:
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self._docs = docs

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        return self._docs[:length] if length is not None else list(self._docs)


class _InMemoryCollection:
    def __init__(self, storage: InMemoryLedgerStorage, ledger_id: str) -> None:
        self._storage = storage
        self._ledger_id = ledger_id

    def find(self, filt: dict[str, Any], sort: list[tuple[str, int]] | None = None) -> _Cursor:
        docs = [
            d
            for d in self._storage._docs.get(self._ledger_id, [])
            if all(d.get(k) == v for k, v in filt.items())
        ]
        if sort:
            for field, direction in reversed(sort):
                docs.sort(key=lambda d: d.get(field, 0), reverse=(direction < 0))
        return _Cursor(docs)


class _InMemoryState:
    def __init__(self) -> None:
        self._data: dict[str, Any] = {}

    async def get(self, key: str) -> Any | None:
        return self._data.get(key)

    async def set(self, key: str, value: Any) -> None:
        self._data[key] = value

    async def delete(self, key: str) -> None:
        self._data.pop(key, None)


class _NoopPublisher:
    async def publish(self, topic: str, event: Any) -> None:
        return None


class TestChaosAttacksAgainstCheckpointer(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self.signer = LocalSigner(
            root / "time-tracker.pem",
            public_key_export_path=root / "public" / "time-tracker.pub.pem",
        )
        self.policy = AllowlistPolicy(
            AllowlistConfig(
                apps={
                    "time-tracker": AppAllowlistEntry(
                        ledgers=["work_types", "verified_days"],
                        key_ids=[self.signer.key_id],
                    )
                },
                expected_start_versions={
                    "time-tracker/work_types/*": 1,
                    "time-tracker/verified_days/*": 1,
                },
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

        # Seed valid v1 on "work_types/dev"
        self.v1_event = await sign_entry_event(
            app_id="time-tracker",
            ledger_id="work_types",
            stream_key="dev",
            version=1,
            prev_hash=None,
            payload={"type": "dev", "label": "Development", "color": "#3b82f6"},
            actor="alice@example.com",
            notes="add dev worktype",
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
            app_id="time-tracker",
            ledger_id="work_types",
            stream_key="dev",
            latest_doc=self.latest_doc,
            signer=self.signer,
        )
        r_sig = await self.receiver.handle_event(bad_sig.model_dump(mode="json"))
        self.assertEqual(r_sig.action, "DROP")
        self.assertIsNotNone(r_sig.incident)
        self.assertFalse(r_sig.incident.halted)
        self.assertIn("signature_invalid", r_sig.incident.reason)

        untrusted = await build_untrusted_key_event(
            app_id="time-tracker",
            ledger_id="work_types",
            stream_key="dev",
            latest_doc=self.latest_doc,
        )
        r_key = await self.receiver.handle_event(untrusted.model_dump(mode="json"))
        self.assertEqual(r_key.action, "DROP")
        self.assertIsNotNone(r_key.incident)
        self.assertFalse(r_key.incident.halted)
        self.assertIn("unauthorized_key", r_key.incident.reason)

        spoof = await build_spoof_app_event(
            spoofed_app_id="evil-app",
            ledger_id="work_types",
            stream_key="dev",
            latest_doc=self.latest_doc,
            signer=self.signer,
        )
        r_spoof = await self.receiver.handle_event(spoof.model_dump(mode="json"))
        self.assertEqual(r_spoof.action, "DROP")
        self.assertIsNotNone(r_spoof.incident)
        self.assertFalse(r_spoof.incident.halted)
        self.assertIn("unauthorized_app", r_spoof.incident.reason)

        cursor = await self.receiver.get_cursor("time-tracker", "work_types", "dev")
        self.assertIsNotNone(cursor)
        self.assertEqual(cursor.status, "active")

    async def test_version_gap_defers_for_retry(self) -> None:
        gap = await build_version_gap_event(
            app_id="time-tracker",
            ledger_id="work_types",
            stream_key="dev",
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
            app_id="time-tracker",
            ledger_id="work_types",
            stream_key="dev",
            latest_doc=self.latest_doc,
            signer=self.signer,
        )
        res = await self.receiver.handle_event(fork.model_dump(mode="json"))
        self.assertEqual(res.action, "DROP")
        self.assertIsNotNone(res.incident)
        self.assertTrue(res.incident.halted)
        self.assertIn("fork_detected", res.incident.reason)

        cursor = await self.receiver.get_cursor("time-tracker", "work_types", "dev")
        self.assertIsNotNone(cursor)
        self.assertEqual(cursor.status, "halted")

    async def test_bad_prev_hash_halts_stream(self) -> None:
        bad_prev = await build_bad_prev_hash_event(
            app_id="time-tracker",
            ledger_id="work_types",
            stream_key="dev",
            latest_doc=self.latest_doc,
            signer=self.signer,
        )
        res = await self.receiver.handle_event(bad_prev.model_dump(mode="json"))
        self.assertEqual(res.action, "DROP")
        self.assertIsNotNone(res.incident)
        self.assertTrue(res.incident.halted)
        self.assertIn("prev_hash_mismatch", res.incident.reason)

        cursor = await self.receiver.get_cursor("time-tracker", "work_types", "dev")
        self.assertIsNotNone(cursor)
        self.assertEqual(cursor.status, "halted")


class TestChaosReplicaRaceCoordinator(unittest.IsolatedAsyncioTestCase):
    async def test_race_simultaneous_conflict_and_retry_storm(self) -> None:
        create_tt_app = _load_time_tracker_create_app()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            signer = LocalSigner(
                root / "time-tracker.pem",
                public_key_export_path=root / "public" / "time-tracker.pub.pem",
            )
            resolver = LocalPemKeyResolver(key_path=root / "public")
            shared_storage = InMemoryLedgerStorage()
            pub = _NoopPublisher()
            auth = Authenticator(mode="insecure-headers")

            tt1 = create_tt_app(
                storage=shared_storage,
                signer=signer,
                key_resolver=resolver,
                publisher=pub,
                authenticator=auth,
                instance_id="time-tracker-1",
                background_worker=False,
            )
            tt2 = create_tt_app(
                storage=shared_storage,
                signer=signer,
                key_resolver=resolver,
                publisher=pub,
                authenticator=auth,
                instance_id="time-tracker-2",
                background_worker=False,
            )

            async with tt1.router.lifespan_context(tt1), tt2.router.lifespan_context(tt2):
                c1 = httpx2.AsyncClient(
                    transport=httpx2.ASGITransport(app=tt1), base_url="http://time-tracker-1"
                )
                c2 = httpx2.AsyncClient(
                    transport=httpx2.ASGITransport(app=tt2), base_url="http://time-tracker-2"
                )
                chaos_app = create_chaos_app(
                    collections={
                        "work_types": _InMemoryCollection(shared_storage, "work_types"),
                        "verified_days": _InMemoryCollection(shared_storage, "verified_days"),
                    },
                    state_client=_InMemoryState(),
                    publisher=pub,
                    signing_key_path=root / "time-tracker.pem",
                    replica_clients={"time-tracker-1": c1, "time-tracker-2": c2},
                )
                try:
                    async with chaos_app.router.lifespan_context(chaos_app):
                        async with httpx2.AsyncClient(
                            transport=httpx2.ASGITransport(app=chaos_app),
                            base_url="http://chaos",
                        ) as chaos_client:
                            # 1. Simultaneous conflict rounds on work_types/dev
                            r_sim = await chaos_client.post(
                                "/chaos/race",
                                json={
                                    "ledger_id": "work_types",
                                    "stream_key": "dev",
                                    "mode": "simultaneous_conflict",
                                    "rounds": 3,
                                    "concurrency_per_replica": 2,
                                },
                            )
                            self.assertEqual(r_sim.status_code, 200, r_sim.text)
                            sim_data = r_sim.json()
                            self.assertEqual(sim_data["summary"]["total_attempts"], 12)
                            self.assertEqual(sim_data["summary"]["other_errors"], 0)
                            self.assertGreaterEqual(sim_data["summary"]["total_wins_201"], 3)
                            self.assertTrue(sim_data["summary"]["versions_contiguous"])
                            self.assertTrue(sim_data["summary"]["all_replicas_valid"])
                            self.assertTrue(sim_data["summary"]["replicas_agree_on_head"])

                            # 2. Retry storm on verified_days/alice (also tests auto-seeding 'dev')
                            r_storm = await chaos_client.post(
                                "/chaos/race",
                                json={
                                    "ledger_id": "verified_days",
                                    "stream_key": "alice",
                                    "mode": "retry_storm",
                                    "concurrency_per_replica": 2,
                                    "total_writes_per_replica": 2,
                                },
                            )
                            self.assertEqual(r_storm.status_code, 200, r_storm.text)
                            storm_data = r_storm.json()
                            self.assertEqual(storm_data["summary"]["total_wins_201"], 8)
                            self.assertEqual(storm_data["summary"]["other_errors"], 0)
                            self.assertTrue(storm_data["summary"]["versions_contiguous"])
                            self.assertTrue(storm_data["summary"]["all_replicas_valid"])
                            self.assertTrue(storm_data["summary"]["replicas_agree_on_head"])
                            self.assertEqual(storm_data["summary"]["db_entry_count"], 8)
                finally:
                    await c1.aclose()
                    await c2.aclose()


if __name__ == "__main__":
    unittest.main()
