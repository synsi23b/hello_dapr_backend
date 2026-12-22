from __future__ import annotations

import base64
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import dapr_ledger
from dapr_ledger import (
    AllowlistPolicy,
    CheckpointReceiver,
    FileCheckpointStorage,
    LedgerRuntime,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry, LedgerEntryAppendedEvent, LedgerEntryData
from dapr_ledger.storage import deserialize_stored_entry, stored_entry_to_dict
from dapr_ledger.testing import InMemoryLedgerStorage
from dapr_ledger.verification import canonical_entry_digest


def _utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.models import VerifiedDay, WorkType  # noqa: E402
from app.reconcile_cli import (  # noqa: E402
    check_cmd,
    cutover_cmd,
    repair_tampered_cmd,
    restore_cmd,
    verify_worm_cmd,
)


class _ForwardingPublisher:
    def __init__(self, receiver: CheckpointReceiver) -> None:
        self.receiver = receiver
        self.events: list[Any] = []

    async def publish(self, topic: str, event: Any) -> None:
        self.events.append((topic, event))
        await self.receiver.handle_event(event.model_dump(mode="json"))


class _InMemoryReplaceCollection:
    def __init__(self, storage: InMemoryLedgerStorage, ledger_id: str) -> None:
        self._storage = storage
        self._ledger_id = ledger_id

    async def replace_one(self, filt: dict[str, Any], replacement: dict[str, Any]) -> None:
        key_map = {"sk": "stream_key", "v": "version"}
        canon_filt = {key_map.get(k, k): v for k, v in filt.items()}
        canon_doc = stored_entry_to_dict(deserialize_stored_entry(replacement))
        docs = self._storage.docs.setdefault(self._ledger_id, [])
        for idx, doc in enumerate(docs):
            if all(doc.get(k) == v for k, v in canon_filt.items()):
                docs[idx] = canon_doc
                return


class TestReconcileCli(unittest.IsolatedAsyncioTestCase):
    async def test_verify_check_repair_restore_and_cutover(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key_path = root / "keys" / "time-tracker.pem"
            pub_path = root / "public" / "time-tracker.pub.pem"
            cp_dir = root / "checkpoints"
            cp_dir.mkdir(parents=True, exist_ok=True)

            signer = LocalSigner(key_path, public_key_export_path=pub_path)
            resolver = LocalPemKeyResolver(key_path=pub_path.parent)
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "time-tracker": AppAllowlistEntry(
                            ledgers=["work_types", "verified_days"],
                            key_ids=[signer.key_id],
                        )
                    },
                    expected_start_versions={
                        "time-tracker/work_types/*": 1,
                        "time-tracker/verified_days/*": 1,
                    },
                    allow_all_local=False,
                )
            )
            cp_storage = FileCheckpointStorage(cp_dir)
            receiver = CheckpointReceiver(
                storage=cp_storage,
                key_resolver=resolver,
                policy=policy,
            )
            prod_storage = InMemoryLedgerStorage()
            pub = _ForwardingPublisher(receiver)

            runtime = LedgerRuntime()
            runtime.configure(
                app_id="time-tracker",
                storage=prod_storage,
                signer=signer,
                key_resolver=resolver,
                publisher=pub,
                background_worker=False,
            )
            wt_ledger = runtime.get_ledger("work_types", schema=WorkType, stream_key="type")
            vd_ledger = runtime.get_ledger("verified_days", schema=VerifiedDay, stream_key="user")

            await wt_ledger.append(
                WorkType(type="dev", label="Development", color="#3b82f6"),
                actor="alice@example.com",
                notes="add dev",
            )
            await vd_ledger.append(
                VerifiedDay(user="alice", date="2026-12-14", entries=[("dev", 1, 8, 12)]),
                actor="alice@example.com",
                notes="v1",
            )
            await vd_ledger.append(
                VerifiedDay(user="alice", date="2026-12-15", entries=[("dev", 1, 9, 17)]),
                actor="alice@example.com",
                notes="v2",
            )
            await runtime.flush()
            await runtime.close()

            # 1. verify-worm passes
            worm_rep = await verify_worm_cmd(
                checkpoint_dir=cp_dir, key_resolver=resolver, policy=policy
            )
            self.assertTrue(worm_rep["valid"])
            self.assertEqual(worm_rep["total_records"], 3)

            # 2. check sees all in_sync
            reports = await check_cmd(
                app_id="time-tracker",
                ledger_ids=["work_types", "verified_days"],
                stream_key=None,
                producer_storage=prod_storage,
                checkpoint_storage=cp_storage,
                key_resolver=resolver,
                policy=policy,
            )
            self.assertEqual([r["classification"] for r in reports], ["in_sync", "in_sync"])

            # 3. Simulate tampering on v1 and rollback of v2 in verified_days/alice
            vd_docs = prod_storage.docs["verified_days"]
            vd_docs[0]["notes"] = "CORRUPTED_BY_CHAOS"
            vd_docs.pop()

            tampered_check = await check_cmd(
                app_id="time-tracker",
                ledger_ids=["verified_days"],
                stream_key="alice",
                producer_storage=prod_storage,
                checkpoint_storage=cp_storage,
                key_resolver=resolver,
                policy=policy,
            )
            self.assertEqual(tampered_check[0]["classification"], "tampered")

            # dry-run then real repair-tampered
            rep_dry = await repair_tampered_cmd(
                app_id="time-tracker",
                ledger_id="verified_days",
                stream_key="alice",
                dry_run=True,
                producer_storage=prod_storage,
                checkpoint_storage=cp_storage,
                key_resolver=resolver,
                policy=policy,
                target_collection=_InMemoryReplaceCollection(prod_storage, "verified_days"),
            )
            self.assertEqual(rep_dry["repaired_versions"], [1])
            self.assertEqual(vd_docs[0]["notes"], "CORRUPTED_BY_CHAOS")

            rep_real = await repair_tampered_cmd(
                app_id="time-tracker",
                ledger_id="verified_days",
                stream_key="alice",
                dry_run=False,
                producer_storage=prod_storage,
                checkpoint_storage=cp_storage,
                key_resolver=resolver,
                policy=policy,
                target_collection=_InMemoryReplaceCollection(prod_storage, "verified_days"),
            )
            self.assertEqual(rep_real["repaired_versions"], [1])
            self.assertEqual(vd_docs[0]["notes"], "v1")

            # Now check shows rollback_detected -> restore dry-run & real
            rb_check = await check_cmd(
                app_id="time-tracker",
                ledger_ids=["verified_days"],
                stream_key="alice",
                producer_storage=prod_storage,
                checkpoint_storage=cp_storage,
                key_resolver=resolver,
                policy=policy,
            )
            self.assertEqual(rb_check[0]["classification"], "rollback_detected")
            self.assertEqual(rb_check[0]["recommended_action"], "restore_from_worm")

            rest_dry = await restore_cmd(
                app_id="time-tracker",
                ledger_id="verified_days",
                stream_key="alice",
                dry_run=True,
                producer_storage=prod_storage,
                checkpoint_storage=cp_storage,
                key_resolver=resolver,
                policy=policy,
            )
            self.assertEqual(rest_dry["restored_versions"], [2])
            self.assertEqual(len(prod_storage.docs["verified_days"]), 1)

            rest_real = await restore_cmd(
                app_id="time-tracker",
                ledger_id="verified_days",
                stream_key="alice",
                dry_run=False,
                producer_storage=prod_storage,
                checkpoint_storage=cp_storage,
                key_resolver=resolver,
                policy=policy,
            )
            self.assertEqual(rest_real["restored_versions"], [2])
            self.assertEqual(len(prod_storage.docs["verified_days"]), 2)

            # 4. Halt verified_days/alice via signed fork event on receiver, then cutover -> alice-v2
            fork_entry = LedgerEntryData(
                app_id="time-tracker",
                ledger_id="verified_days",
                ledger_module_version=dapr_ledger.__version__,
                stream_key="alice",
                version=2,
                actor="evil@chaos.local",
                notes="CHAOS_FORK",
                timestamp=_utc_now_iso(),
                prev_hash=vd_docs[0]["entry_hash"],
                payload={"user": "alice", "date": "2026-12-15T00:00:00Z", "entries": [["dev", 1, 9, 23]]},
            )
            fork_digest = canonical_entry_digest(fork_entry)
            fork_sig = base64.b64encode(await signer.sign(fork_digest)).decode("ascii")
            fork_event = LedgerEntryAppendedEvent(
                event_version=1,
                event_id=fork_digest.hex(),
                entry=fork_entry,
                entry_hash=fork_digest.hex(),
                key_id=signer.key_id,
                algorithm=signer.algorithm,
                signature=fork_sig,
            )
            fork_res = await receiver.handle_event(fork_event.model_dump(mode="json"))
            self.assertEqual(fork_res.action, "DROP")
            self.assertTrue(fork_res.incident and fork_res.incident.halted)

            halted_check = await check_cmd(
                app_id="time-tracker",
                ledger_ids=["verified_days"],
                stream_key="alice",
                producer_storage=prod_storage,
                checkpoint_storage=cp_storage,
                key_resolver=resolver,
                policy=policy,
            )
            self.assertEqual(halted_check[0]["cursor_status"], "halted")
            self.assertEqual(halted_check[0]["recommended_action"], "cutover_new_epoch")

            # Cutover both verified_days/alice -> alice-v2 and work_types/dev -> dev-v2
            vd_cut = await cutover_cmd(
                app_id="time-tracker",
                ledger_id="verified_days",
                old_stream_key="alice",
                new_stream_key="alice-v2",
                actor="ops@example.com",
                notes="resume after chaos",
                producer_storage=prod_storage,
                checkpoint_storage=cp_storage,
                signer=signer,
                key_resolver=resolver,
                policy=policy,
                publisher=pub,
            )
            self.assertEqual(vd_cut["new_stream_key"], "alice-v2")
            self.assertEqual(vd_cut["genesis_version"], 1)
            self.assertEqual(vd_cut["anchored_from_version"], 2)

            wt_cut = await cutover_cmd(
                app_id="time-tracker",
                ledger_id="work_types",
                old_stream_key="dev",
                new_stream_key="dev-v2",
                actor="ops@example.com",
                notes="resume worktype after chaos",
                producer_storage=prod_storage,
                checkpoint_storage=cp_storage,
                signer=signer,
                key_resolver=resolver,
                policy=policy,
                publisher=pub,
            )
            self.assertEqual(wt_cut["new_stream_key"], "dev-v2")

            alice_v2_cursor = await receiver.get_cursor("time-tracker", "verified_days", "alice-v2")
            self.assertIsNotNone(alice_v2_cursor)
            self.assertEqual(alice_v2_cursor.status, "active")
            self.assertEqual(alice_v2_cursor.last_version, 1)

            await cp_storage.close()


if __name__ == "__main__":
    unittest.main()
