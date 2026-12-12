from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from pymongo.errors import DuplicateKeyError

# Allow importing app.* from config-ledger/
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.jcs import canonicalize  # noqa: E402
from app.ledger import ConcurrentWriteError, TypedLedger  # noqa: E402
from app.models import AppConfig, LedgerEntryAppendedEvent  # noqa: E402
from app.signing import LocalSigner  # noqa: E402


class InMemoryCursor:
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self._docs = docs

    async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
        return list(self._docs[:length]) if length is not None else list(self._docs)


class FakeTransaction:
    async def __aenter__(self) -> FakeTransaction:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None


class FakeSession:
    def start_transaction(self) -> FakeTransaction:
        return FakeTransaction()

    async def __aenter__(self) -> FakeSession:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None


class FakeClient:
    async def start_session(self) -> FakeSession:
        return FakeSession()


class InMemoryCollection:
    def __init__(self, database: FakeDB) -> None:
        self.database = database
        self.docs: list[dict[str, Any]] = []
        self.fail_next_insert: Exception | None = None

    async def create_index(self, keys: list[tuple[str, int]], unique: bool = False) -> None:
        return None

    async def find_one(
        self, filt: dict[str, Any], sort: list[tuple[str, int]] | None = None, session: Any = None
    ) -> dict[str, Any] | None:
        matches = [d for d in self.docs if all(d.get(k) == v for k, v in filt.items())]
        if sort and matches:
            for field, direction in reversed(sort):
                matches.sort(key=lambda d: d[field], reverse=(direction < 0))
        return dict(matches[0]) if matches else None

    async def insert_one(self, doc: dict[str, Any], session: Any = None) -> None:
        if self.fail_next_insert is not None:
            err = self.fail_next_insert
            self.fail_next_insert = None
            raise err
        self.docs.append(dict(doc))

    async def update_one(self, filt: dict[str, Any], update: dict[str, Any]) -> None:
        for doc in self.docs:
            if all(doc.get(k) == v for k, v in filt.items()):
                if "$set" in update:
                    doc.update(update["$set"])
                return

    def find(self, filt: dict[str, Any], sort: list[tuple[str, int]] | None = None) -> InMemoryCursor:
        matches = [dict(d) for d in self.docs if all(d.get(k) == v for k, v in filt.items())]
        if sort:
            for field, direction in reversed(sort):
                matches.sort(key=lambda d: d[field], reverse=(direction < 0))
        return InMemoryCursor(matches)

    async def distinct(self, field: str) -> list[Any]:
        seen = []
        for d in self.docs:
            val = d.get(field)
            if val not in seen:
                seen.append(val)
        return seen


class FakeDB:
    def __init__(self) -> None:
        self.client = FakeClient()
        self.collections: dict[str, InMemoryCollection] = {}

    def __getitem__(self, name: str) -> InMemoryCollection:
        if name not in self.collections:
            self.collections[name] = InMemoryCollection(self)
        return self.collections[name]


class RecordingPublisher:
    def __init__(self) -> None:
        self.events: list[tuple[str, LedgerEntryAppendedEvent]] = []
        self.fail_next: Exception | None = None

    async def publish(self, topic: str, event: LedgerEntryAppendedEvent) -> None:
        if self.fail_next is not None:
            err = self.fail_next
            self.fail_next = None
            raise err
        self.events.append((topic, event))


class TestTypedLedgerAndSigning(unittest.IsolatedAsyncioTestCase):
    async def test_local_signer_persists_key_and_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_path = Path(tmp) / "keys" / "test.pem"
            signer1 = LocalSigner(key_path)
            self.assertTrue(key_path.exists())
            digest = b"a" * 32
            sig = await signer1.sign(digest)
            self.assertEqual(len(sig), 64)
            self.assertTrue(await signer1.verify(digest, sig))

            # Reloading from disk keeps the same key_id and verifies earlier signatures
            signer2 = LocalSigner(key_path)
            self.assertEqual(signer1.key_id, signer2.key_id)
            self.assertTrue(await signer2.verify(digest, sig))
            self.assertFalse(await signer2.verify(b"b" * 32, sig))

    async def test_append_hash_chain_publish_and_tamper_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "signing.pem")
            db = FakeDB()
            publisher = RecordingPublisher()

            ledger = TypedLedger(
                collection=db["app_config_ledger"],
                config_model=AppConfig,
                signer=signer,
                publisher=publisher,
                collection_name="app_config_ledger",
            )
            await ledger.ensure_indexes()

            v1 = await ledger.append("checkout", AppConfig(), actor="alice", notes="initial rollout")
            v2 = await ledger.append(
                "checkout",
                AppConfig(log_level="DEBUG", max_retries=5),
                actor="bob",
                notes="enable debug",
            )

            self.assertEqual(v1.version, 1)
            self.assertIsNone(v1.prev_hash)
            self.assertEqual(v1.notes, "initial rollout")
            self.assertEqual(v2.version, 2)
            self.assertEqual(v2.prev_hash, v1.entry_hash)
            self.assertTrue(v1.published)
            self.assertTrue(v2.published)
            self.assertEqual(len(publisher.events), 2)
            topic, ev2 = publisher.events[1]
            self.assertEqual(topic, "ledger-entries")
            self.assertEqual(ev2.event_id, v2.entry_hash)
            self.assertEqual(ev2.entry.app_id, "config-ledger")
            self.assertEqual(ev2.entry.ledger_id, "app_config_ledger")
            self.assertEqual(ev2.entry.ledger_module_version, "0.2.0")
            self.assertEqual(ev2.entry.stream_key, "checkout")
            self.assertEqual(ev2.entry.actor, "bob")
            self.assertEqual(ev2.entry.notes, "enable debug")
            self.assertEqual(ev2.entry.prev_hash, v1.entry_hash)
            self.assertEqual(ev2.signature, v2.signature)

            # Fast unverified reads: get_latest, get_history, list_configs
            latest = await ledger.get_latest("checkout")
            self.assertIsNotNone(latest)
            self.assertEqual(latest.version, 2)
            history = await ledger.get_history("checkout")
            self.assertEqual([h.version for h in history], [1, 2])

            unverified_summaries = await ledger.list_configs()
            self.assertEqual(len(unverified_summaries), 1)
            self.assertEqual(unverified_summaries[0].status, "unverified")
            self.assertEqual(unverified_summaries[0].tamper_reasons, [])

            # Explicit full-chain verification
            summaries = await ledger.verify_all()
            self.assertEqual(len(summaries), 1)
            self.assertEqual(summaries[0].status, "valid")
            self.assertEqual(summaries[0].tamper_reasons, [])
            self.assertFalse(hasattr(summaries[0], "notes"))

            key_verified = await ledger.verify_key("checkout")
            self.assertEqual(len(key_verified), 2)
            self.assertTrue(all(item.status == "valid" for item in key_verified))
            # Tamper v1 value + notes in MongoDB -> detected as tampered
            col = db["app_config_ledger"]
            original_v1 = dict(col.docs[0])
            col.docs[0]["value"] = {**col.docs[0]["value"], "max_retries": -5}
            col.docs[0]["notes"] = "HACKED"

            tampered_summaries = await ledger.verify_all()
            self.assertEqual(tampered_summaries[0].status, "tampered")
            self.assertTrue(any("schema_violation" in r for r in tampered_summaries[0].tamper_reasons))
            self.assertTrue(any("entry_hash_mismatch" in r for r in tampered_summaries[0].tamper_reasons))
            self.assertTrue(any("signature_invalid" in r for r in tampered_summaries[0].tamper_reasons))

            # Revert v1 -> valid again
            col.docs[0] = original_v1
            reverted_summaries = await ledger.verify_all()
            self.assertEqual(reverted_summaries[0].status, "valid")

            # Break v2 prev_hash -> detected as tampered
            col.docs[1]["prev_hash"] = "corrupted-hash"
            broken_chain = await ledger.verify_all()
            self.assertEqual(broken_chain[0].status, "tampered")
            self.assertTrue(any("v2:prev_hash_mismatch" in r for r in broken_chain[0].tamper_reasons))

            # Revert v2 prev_hash and simulate Go/Dapr JSON round-trip turning 100.0 -> 100
            col.docs[1]["prev_hash"] = v1.entry_hash
            col.docs[0]["value"] = {**col.docs[0]["value"], "rate_limit_rps": 100}
            reverted_summaries = await ledger.verify_all()
            self.assertEqual(reverted_summaries[0].status, "valid")

    async def test_concurrent_write_bounces_without_publishing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "signing.pem")
            db = FakeDB()
            publisher = RecordingPublisher()
            ledger = TypedLedger(
                collection=db["app_config_ledger"],
                config_model=AppConfig,
                signer=signer,
                publisher=publisher,
                collection_name="app_config_ledger",
            )
            db["app_config_ledger"].fail_next_insert = DuplicateKeyError("E11000 duplicate key")
            with self.assertRaises(ConcurrentWriteError):
                await ledger.append("checkout", AppConfig(), actor="alice", notes="late write")
            self.assertEqual(len(publisher.events), 0)


    async def test_publish_failure_persists_unpublished_and_retries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = LocalSigner(Path(tmp) / "signing.pem")
            db = FakeDB()
            publisher = RecordingPublisher()
            ledger = TypedLedger(
                collection=db["app_config_ledger"],
                config_model=AppConfig,
                signer=signer,
                publisher=publisher,
                collection_name="app_config_ledger",
            )

            publisher.fail_next = RuntimeError("dapr sidecar down")
            entry = await ledger.append("checkout", AppConfig(), actor="alice", notes="during outage")
            self.assertFalse(entry.published)
            self.assertEqual(len(publisher.events), 0)

            # Background retry picks up published=False and marks published=True
            retried = await ledger.retry_unpublished()
            self.assertEqual(retried, 1)
            self.assertEqual(len(publisher.events), 1)
            latest = await ledger.get_latest("checkout")
            self.assertTrue(latest.published)
            self.assertEqual(await ledger.retry_unpublished(), 0)


class TestJcsCanonicalization(unittest.TestCase):
    def test_rfc8785_numbers_and_key_order(self) -> None:
        self.assertEqual(canonicalize(0.0), b"0")
        self.assertEqual(canonicalize(-0.0), b"0")
        self.assertEqual(canonicalize(100.0), b"100")
        self.assertEqual(canonicalize(4.50), b"4.5")
        self.assertEqual(canonicalize(2e-3), b"0.002")
        self.assertEqual(canonicalize(1e-6), b"0.000001")
        self.assertEqual(canonicalize(1e-7), b"1e-7")
        self.assertEqual(canonicalize(1e20), b"100000000000000000000")
        self.assertEqual(canonicalize(1e21), b"1e+21")
        self.assertEqual(canonicalize(333333333.3333333), b"333333333.3333333")
        self.assertEqual(canonicalize(1e-27), b"1e-27")
        self.assertEqual(
            canonicalize({"b": 1, "a": 2, "c": "\n\x01"}),
            b'{"a":2,"b":1,"c":"\\n\\u0001"}',
        )

    def test_rejects_non_finite_floats(self) -> None:
        with self.assertRaises(ValueError):
            canonicalize(float("nan"))
        with self.assertRaises(ValueError):
            canonicalize(float("inf"))


if __name__ == "__main__":
    unittest.main()
