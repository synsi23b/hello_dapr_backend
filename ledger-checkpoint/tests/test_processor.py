from __future__ import annotations

import asyncio
import base64
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.jcs import canonicalize  # noqa: E402
from app.keys import AllowlistPolicy, KeyResolutionTransientError, LocalPemKeyResolver  # noqa: E402
from app.models import AllowlistConfig, AppAllowlistEntry, CheckpointRecord, LedgerEntryData  # noqa: E402
from app.processor import CheckpointProcessor  # noqa: E402
from app.storage import (  # noqa: E402
    BlobAlreadyExistsError,
    InMemoryCheckpointStorage,
    PreconditionFailedError,
)


class _TestSigner:
    def __init__(self, key_id: str | None = None) -> None:
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        pub_pem = self.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        self.pub_pem = pub_pem
        fp = hashlib.sha256(pub_pem).hexdigest()[:12]
        self.key_id = key_id or f"local-es256-{fp}"

    def make_event(
        self,
        *,
        app_id: str = "config-ledger",
        ledger_id: str = "app_config_ledger",
        stream_key: str = "rate-limits",
        version: int = 1,
        actor: str = "alice@example.com",
        notes: str = "update limit",
        prev_hash: str | None = None,
        payload: dict[str, Any] | None = None,
        timestamp: str = "2026-12-12T15:30:00Z",
    ) -> dict[str, Any]:
        entry = {
            "app_id": app_id,
            "ledger_id": ledger_id,
            "ledger_module_version": "0.2.0",
            "stream_key": stream_key,
            "version": version,
            "actor": actor,
            "notes": notes,
            "timestamp": timestamp,
            "prev_hash": prev_hash,
            "payload": payload if payload is not None else {"rate_limit_rps": 100.0},
        }
        digest = hashlib.sha256(canonicalize(entry)).digest()
        entry_hash = digest.hex()
        der_sig = self.private_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r, s = utils.decode_dss_signature(der_sig)
        sig_b64 = base64.b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).decode("ascii")
        return {
            "event_version": 1,
            "event_id": entry_hash,
            "entry": entry,
            "entry_hash": entry_hash,
            "key_id": self.key_id,
            "algorithm": "ES256",
            "signature": sig_b64,
        }


class _TransientFailKeyResolver:
    async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey:
        raise KeyResolutionTransientError("Key Vault timeout")


class TestCheckpointProcessor(unittest.IsolatedAsyncioTestCase):
    def _setup_local(
        self, tmp: str, *, allow_all_local: bool = True, policy: AllowlistPolicy | None = None
    ) -> tuple[_TestSigner, InMemoryCheckpointStorage, LocalPemKeyResolver, CheckpointProcessor]:
        signer = _TestSigner()
        pub_path = Path(tmp) / f"{signer.key_id}.pem"
        pub_path.write_bytes(signer.pub_pem)
        storage = InMemoryCheckpointStorage()
        resolver = LocalPemKeyResolver(key_path=Path(tmp))
        pol = policy or AllowlistPolicy(AllowlistConfig(allow_all_local=allow_all_local))
        proc = CheckpointProcessor(storage=storage, key_resolver=resolver, policy=pol)
        return signer, storage, resolver, proc

    async def test_accepts_valid_chain_and_links_checkpoint_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer, storage, _, proc = self._setup_local(tmp)
            e1 = signer.make_event(version=1, prev_hash=None)
            r1 = await proc.process_raw_event(e1)
            self.assertEqual(r1.action, "SUCCESS")

            e2 = signer.make_event(version=2, prev_hash=e1["entry_hash"], payload={"rate_limit_rps": 250})
            r2 = await proc.process_raw_event(e2)
            self.assertEqual(r2.action, "SUCCESS")

            cp1 = await storage.get_checkpoint("config-ledger", "app_config_ledger", "rate-limits", 1)
            cp2 = await storage.get_checkpoint("config-ledger", "app_config_ledger", "rate-limits", 2)
            assert cp1 and cp2
            self.assertIsNone(cp1.prev_checkpoint_hash)
            self.assertEqual(cp2.prev_checkpoint_hash, cp1.checkpoint_hash)

            metrics = await proc.get_metrics()
            self.assertEqual(metrics.checkpoints_written, 2)
            self.assertEqual(metrics.active_streams, 1)
            self.assertEqual(metrics.halted_streams, 0)

    async def test_invalid_signature_halts_only_affected_stream(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer, storage, _, proc = self._setup_local(tmp)
            e1 = signer.make_event(stream_key="stream-a", version=1)
            self.assertEqual((await proc.process_raw_event(e1)).action, "SUCCESS")

            bad = signer.make_event(stream_key="stream-a", version=2, prev_hash=e1["entry_hash"])
            bad["signature"] = base64.b64encode(b"\x01" * 64).decode("ascii")
            res = await proc.process_raw_event(bad)
            self.assertEqual(res.action, "DROP")
            self.assertEqual(res.incident.reason, "signature_invalid")

            # Subsequent valid event on halted stream is still rejected without auto-reset
            e2_valid = signer.make_event(stream_key="stream-a", version=2, prev_hash=e1["entry_hash"])
            res_halted = await proc.process_raw_event(e2_valid)
            self.assertEqual(res_halted.action, "DROP")
            self.assertTrue(res_halted.detail.startswith("stream_halted:"))

            # Unrelated stream keeps working
            other = signer.make_event(stream_key="stream-b", version=1)
            self.assertEqual((await proc.process_raw_event(other)).action, "SUCCESS")

            cursor_a, _ = await storage.get_cursor("config-ledger", "app_config_ledger", "stream-a")
            assert cursor_a
            self.assertEqual(cursor_a.status, "halted")

    async def test_hash_mismatch_and_prev_hash_mismatch_halt_stream(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer, _, _, proc = self._setup_local(tmp)
            bad_hash = signer.make_event(stream_key="s1", version=1)
            bad_hash["entry"]["notes"] = "tampered-in-flight"
            res1 = await proc.process_raw_event(bad_hash)
            self.assertEqual(res1.action, "DROP")
            self.assertEqual(res1.incident.reason, "entry_hash_mismatch")

            v1 = signer.make_event(stream_key="s2", version=1)
            self.assertEqual((await proc.process_raw_event(v1)).action, "SUCCESS")
            bad_prev = signer.make_event(stream_key="s2", version=2, prev_hash="wrong-prev")
            res2 = await proc.process_raw_event(bad_prev)
            self.assertEqual(res2.action, "DROP")
            self.assertEqual(res2.incident.reason, "prev_hash_mismatch")

    async def test_duplicates_identical_vs_conflicting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer, storage, _, proc = self._setup_local(tmp)
            v1 = signer.make_event(version=1)
            self.assertEqual((await proc.process_raw_event(v1)).action, "SUCCESS")

            # Identical redelivery (e.g. producer retry_unpublished crash recovery)
            dup = await proc.process_raw_event(dict(v1))
            self.assertEqual(dup.action, "SUCCESS")
            self.assertEqual(dup.detail, "duplicate_accepted")
            self.assertEqual((await proc.get_metrics()).duplicates_accepted, 1)

            # Conflicting duplicate at version 1
            conflict = signer.make_event(version=1, notes="rewritten history")
            res = await proc.process_raw_event(conflict)
            self.assertEqual(res.action, "DROP")
            self.assertEqual(res.incident.reason, "conflicting_duplicate_version")
            cp1 = await storage.get_checkpoint("config-ledger", "app_config_ledger", "rate-limits", 1)
            assert cp1
            self.assertEqual(cp1.entry.notes, "update limit")

    async def test_version_gap_returns_retry_then_accepts_in_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer, _, _, proc = self._setup_local(tmp)
            v1 = signer.make_event(version=1)
            v2 = signer.make_event(version=2, prev_hash=v1["entry_hash"])
            v3 = signer.make_event(version=3, prev_hash=v2["entry_hash"])

            self.assertEqual((await proc.process_raw_event(v1)).action, "SUCCESS")
            gap = await proc.process_raw_event(v3)
            self.assertEqual(gap.action, "RETRY")
            self.assertIn("version_gap", gap.detail)

            self.assertEqual((await proc.process_raw_event(v2)).action, "SUCCESS")
            self.assertEqual((await proc.process_raw_event(v3)).action, "SUCCESS")
            self.assertEqual((await proc.get_metrics()).gaps_deferred, 1)

    async def test_missing_actor_or_notes_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer, _, _, proc = self._setup_local(tmp)
            no_notes = signer.make_event(notes="   ")
            res = await proc.process_raw_event(no_notes)
            self.assertEqual(res.action, "DROP")
            self.assertEqual(res.incident.reason, "missing_actor_or_notes")

    async def test_allowlist_enforces_app_ledger_and_key_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            k1 = _TestSigner(key_id="https://vault.vault.azure.net/keys/config-ledger/v1")
            k2 = _TestSigner(key_id="https://vault.vault.azure.net/keys/config-ledger/v2")
            Path(tmp, "k1.pem").write_bytes(k1.pub_pem)
            Path(tmp, "k2.pem").write_bytes(k2.pub_pem)

            resolver = LocalPemKeyResolver(
                keys_by_id={
                    k1.key_id: Path(tmp, "k1.pem"),
                    k2.key_id: Path(tmp, "k2.pem"),
                }
            )
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "config-ledger": AppAllowlistEntry(
                            ledgers=["app_config_ledger"],
                            key_ids=[k1.key_id, k2.key_id],
                        )
                    }
                )
            )
            storage = InMemoryCheckpointStorage()
            proc = CheckpointProcessor(storage=storage, key_resolver=resolver, policy=policy)

            # Historical key v1 accepted
            e1 = k1.make_event(version=1)
            self.assertEqual((await proc.process_raw_event(e1)).action, "SUCCESS")
            # Rotated key v2 accepted
            e2 = k2.make_event(version=2, prev_hash=e1["entry_hash"])
            self.assertEqual((await proc.process_raw_event(e2)).action, "SUCCESS")

            # Unowned ledger rejected
            bad_ledger = k2.make_event(ledger_id="billing_ledger", version=1)
            res_ledger = await proc.process_raw_event(bad_ledger)
            self.assertEqual(res_ledger.action, "DROP")
            self.assertIn("unauthorized_ledger_id", res_ledger.detail)

            # Unknown key version rejected
            k3 = _TestSigner(key_id="https://vault.vault.azure.net/keys/config-ledger/v3")
            bad_key = k3.make_event(stream_key="other", version=1)
            res_key = await proc.process_raw_event(bad_key)
            self.assertEqual(res_key.action, "DROP")
            self.assertIn("unauthorized_key_id", res_key.detail)

    async def test_empty_stream_anchoring_and_pinned_start_version(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = _TestSigner()
            Path(tmp, f"{signer.key_id}.pem").write_bytes(signer.pub_pem)
            policy = AllowlistPolicy(
                AllowlistConfig(
                    allow_all_local=True,
                    expected_start_versions={"config-ledger/app_config_ledger/pinned": 50},
                )
            )
            storage = InMemoryCheckpointStorage()
            proc = CheckpointProcessor(
                storage=storage,
                key_resolver=LocalPemKeyResolver(key_path=Path(tmp)),
                policy=policy,
            )

            # Unpinned stream anchors on first valid version received (e.g. v42)
            unpinned = signer.make_event(stream_key="legacy", version=42, prev_hash="legacy-41")
            self.assertEqual((await proc.process_raw_event(unpinned)).action, "SUCCESS")
            cur_legacy, _ = await storage.get_cursor("config-ledger", "app_config_ledger", "legacy")
            assert cur_legacy
            self.assertEqual(cur_legacy.start_version, 42)

            # Pinned stream defers v51 with RETRY until v50 arrives
            e51 = signer.make_event(stream_key="pinned", version=51, prev_hash="hash-50")
            self.assertEqual((await proc.process_raw_event(e51)).action, "RETRY")
            e50 = signer.make_event(stream_key="pinned", version=50, prev_hash="hash-49")
            e51_chained = signer.make_event(stream_key="pinned", version=51, prev_hash=e50["entry_hash"])
            self.assertEqual((await proc.process_raw_event(e50)).action, "SUCCESS")
            self.assertEqual((await proc.process_raw_event(e51_chained)).action, "SUCCESS")

    async def test_restart_and_crash_recovery_between_blob_and_cursor(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer, storage, resolver, proc1 = self._setup_local(tmp)
            e1 = signer.make_event(version=1)
            self.assertEqual((await proc1.process_raw_event(e1)).action, "SUCCESS")

            # Simulate crash after checkpoint blob write but before cursor update for v2
            e2 = signer.make_event(version=2, prev_hash=e1["entry_hash"])
            storage.fail_next_put_cursor = PreconditionFailedError("simulated crash")
            res_crash = await proc1.process_raw_event(e2)
            self.assertEqual(res_crash.action, "RETRY")

            # Restart with a fresh CheckpointProcessor sharing the same storage
            proc2 = CheckpointProcessor(
                storage=storage,
                key_resolver=resolver,
                policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
            )
            res_recover = await proc2.process_raw_event(e2)
            self.assertEqual(res_recover.action, "SUCCESS")
            self.assertEqual(res_recover.detail, "recovered_existing_checkpoint")

            cursor, _ = await storage.get_cursor("config-ledger", "app_config_ledger", "rate-limits")
            assert cursor
            self.assertEqual(cursor.last_version, 2)

    async def test_storage_if_none_match_and_etag_protection(self) -> None:
        storage = InMemoryCheckpointStorage()
        rec = CheckpointRecord(
            entry=LedgerEntryData(
                app_id="config-ledger",
                ledger_id="app_config_ledger",
                ledger_module_version="0.2.0",
                stream_key="s",
                version=1,
                actor="alice",
                notes="init",
                timestamp="2026-12-12T15:30:00Z",
                prev_hash=None,
                payload={"x": 1},
            ),
            entry_hash="abc",
            checkpoint_hash="def",
            prev_checkpoint_hash=None,
            start_version=1,
            key_id="k1",
            algorithm="ES256",
            signature="sig",
            accepted_at="2026-12-12T15:30:01Z",
        )
        await storage.put_checkpoint_if_absent(rec)
        with self.assertRaises(BlobAlreadyExistsError):
            await storage.put_checkpoint_if_absent(rec)

    async def test_transient_key_vault_error_returns_retry_without_halting(self) -> None:
        signer = _TestSigner()
        storage = InMemoryCheckpointStorage()
        proc = CheckpointProcessor(
            storage=storage,
            key_resolver=_TransientFailKeyResolver(),
            policy=AllowlistPolicy(AllowlistConfig(allow_all_local=True)),
        )
        res = await proc.process_raw_event(signer.make_event(version=1))
        self.assertEqual(res.action, "RETRY")
        self.assertEqual(len(await storage.list_incidents()), 0)

    async def test_wildcard_expected_start_version_and_exact_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = _TestSigner()
            Path(tmp, f"{signer.key_id}.pem").write_bytes(signer.pub_pem)
            policy = AllowlistPolicy(
                AllowlistConfig(
                    allow_all_local=True,
                    expected_start_versions={
                        "config-ledger/app_config_ledger/*": 1,
                        "config-ledger/app_config_ledger/legacy": 50,
                    },
                )
            )
            storage = InMemoryCheckpointStorage()
            proc = CheckpointProcessor(
                storage=storage,
                key_resolver=LocalPemKeyResolver(key_path=Path(tmp)),
                policy=policy,
            )

            # Greenfield stream defers v2 with RETRY until v1 arrives
            v1 = signer.make_event(stream_key="greenfield", version=1, prev_hash=None)
            v2 = signer.make_event(stream_key="greenfield", version=2, prev_hash=v1["entry_hash"])
            self.assertEqual((await proc.process_raw_event(v2)).action, "RETRY")
            self.assertEqual((await proc.process_raw_event(v1)).action, "SUCCESS")
            self.assertEqual((await proc.process_raw_event(v2)).action, "SUCCESS")

            # Exact override takes precedence over wildcard
            e50 = signer.make_event(stream_key="legacy", version=50, prev_hash="hash-49")
            self.assertEqual((await proc.process_raw_event(e50)).action, "SUCCESS")
            cur, _ = await storage.get_cursor("config-ledger", "app_config_ledger", "legacy")
            assert cur
            self.assertEqual(cur.start_version, 50)

    async def test_concurrent_out_of_order_delivery_serialized_by_stream_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            signer = _TestSigner()
            Path(tmp, f"{signer.key_id}.pem").write_bytes(signer.pub_pem)
            policy = AllowlistPolicy(
                AllowlistConfig(
                    allow_all_local=True,
                    expected_start_versions={"config-ledger/app_config_ledger/*": 1},
                )
            )
            storage = InMemoryCheckpointStorage()
            proc = CheckpointProcessor(
                storage=storage,
                key_resolver=LocalPemKeyResolver(key_path=Path(tmp)),
                policy=policy,
            )

            v1 = signer.make_event(stream_key="race", version=1, prev_hash=None)
            v2 = signer.make_event(stream_key="race", version=2, prev_hash=v1["entry_hash"])

            res_v2, res_v1 = await asyncio.gather(
                proc.process_raw_event(v2),
                proc.process_raw_event(v1),
            )
            self.assertEqual(res_v1.action, "SUCCESS")
            self.assertEqual(res_v2.action, "RETRY")
            self.assertEqual(len(await storage.list_incidents()), 0)

            res_v2_retry = await proc.process_raw_event(v2)
            self.assertEqual(res_v2_retry.action, "SUCCESS")
            cp1 = await storage.get_checkpoint("config-ledger", "app_config_ledger", "race", 1)
            cp2 = await storage.get_checkpoint("config-ledger", "app_config_ledger", "race", 2)
            assert cp1 and cp2
            self.assertEqual(cp2.prev_checkpoint_hash, cp1.checkpoint_hash)


if __name__ == "__main__":
    unittest.main()
