from __future__ import annotations

import base64
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import dapr_ledger
import httpx2
from dapr_ledger import AllowlistPolicy, LocalPemKeyResolver, LocalSigner
from dapr_ledger.models import (
    AllowlistConfig,
    AppAllowlistEntry,
    HeadAttestationData,
    HeadAttestationEvent,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    StreamHead,
)
from dapr_ledger.verification import (
    canonical_attestation_digest,
    canonical_entry_digest,
)


def _utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.main import create_app  # noqa: E402


async def _make_entry_event(
    *,
    app_id: str = "time-tracker",
    ledger_id: str = "work_types",
    stream_key: str = "dev",
    version: int = 1,
    prev_hash: str | None = None,
    payload: dict[str, Any] | None = None,
    signer: LocalSigner,
    corrupt_sig: bool = False,
) -> LedgerEntryAppendedEvent:
    entry = LedgerEntryData(
        app_id=app_id,
        ledger_id=ledger_id,
        ledger_module_version=dapr_ledger.__version__,
        stream_key=stream_key,
        version=version,
        actor="alice@example.com",
        notes=f"write {stream_key} v{version}",
        timestamp=_utc_now_iso(),
        prev_hash=prev_hash,
        payload=payload if payload is not None else {"type": stream_key, "label": "Dev", "color": "#3b82f6"},
    )
    digest = canonical_entry_digest(entry)
    sig = bytearray(await signer.sign(digest))
    if corrupt_sig:
        sig[0] ^= 0xFF
    return LedgerEntryAppendedEvent(
        event_version=1,
        event_id=digest.hex(),
        entry=entry,
        entry_hash=digest.hex(),
        key_id=signer.key_id,
        algorithm=signer.algorithm,
        signature=base64.b64encode(bytes(sig)).decode("ascii"),
    )


class TestWorktypeMirror(unittest.IsolatedAsyncioTestCase):
    async def test_verifies_public_key_tracks_last_seen_and_rejects_forgeries(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tt_key = root / "keys" / "time-tracker.pem"
            tt_pub = root / "public" / "time-tracker.pub.pem"
            signer = LocalSigner(tt_key, public_key_export_path=tt_pub)
            rogue_signer = LocalSigner(root / "keys" / "rogue.pem")
            resolver = LocalPemKeyResolver(key_path=tt_pub)

            app = create_app(
                key_resolver=resolver,
                public_key_path=tt_pub,
                app_api_token="test-dapr-token",
            )

            async with app.router.lifespan_context(app):
                transport = httpx2.ASGITransport(app=app)
                async with httpx2.AsyncClient(
                    transport=transport,
                    base_url="http://mirror",
                    headers={"dapr-api-token": "test-dapr-token"},
                ) as client:
                    # Subscribe config
                    sub = await client.get("/dapr/subscribe")
                    self.assertEqual(sub.status_code, 200)
                    self.assertEqual(sub.json()[0]["topic"], "ledger-entries")

                    # Health reports trusted public key_id
                    health = await client.get("/health")
                    self.assertEqual(health.status_code, 200)
                    self.assertEqual(health.json()["trusted_key_ids"], [signer.key_id])

                    # Valid v1 & v2 for "dev"
                    e1 = await _make_entry_event(stream_key="dev", version=1, signer=signer)
                    e2 = await _make_entry_event(
                        stream_key="dev",
                        version=2,
                        prev_hash=e1.entry_hash,
                        payload={"type": "dev", "label": "Engineering", "color": "#22c55e"},
                        signer=signer,
                    )
                    # Wrap as Dapr CloudEvent for v1, raw for v2
                    r1 = await client.post(
                        "/events/ledger-entries",
                        json={"data": e1.model_dump(mode="json")},
                    )
                    self.assertEqual(r1.json(), {"status": "SUCCESS"})

                    r2 = await client.post(
                        "/events/ledger-entries",
                        json=e2.model_dump(mode="json"),
                    )
                    self.assertEqual(r2.json(), {"status": "SUCCESS"})

                    # Stale v1 does not overwrite v2
                    r_stale = await client.post(
                        "/events/ledger-entries",
                        json=e1.model_dump(mode="json"),
                    )
                    self.assertEqual(r_stale.json(), {"status": "SUCCESS"})

                    # Exact duplicate v2 is idempotent
                    r_dup = await client.post(
                        "/events/ledger-entries",
                        json=e2.model_dump(mode="json"),
                    )
                    self.assertEqual(r_dup.json(), {"status": "SUCCESS"})

                    # Fork at v2 with valid signature is dropped and recorded
                    e2_fork = await _make_entry_event(
                        stream_key="dev",
                        version=2,
                        prev_hash=e1.entry_hash,
                        payload={"type": "dev", "label": "FORKED", "color": "#ef4444"},
                        signer=signer,
                    )
                    r_fork = await client.post(
                        "/events/ledger-entries",
                        json=e2_fork.model_dump(mode="json"),
                    )
                    self.assertEqual(r_fork.json(), {"status": "DROP"})

                    # Bad signature -> DROP + rejected
                    e_bad_sig = await _make_entry_event(
                        stream_key="ops", version=1, signer=signer, corrupt_sig=True
                    )
                    r_bad_sig = await client.post(
                        "/events/ledger-entries",
                        json=e_bad_sig.model_dump(mode="json"),
                    )
                    self.assertEqual(r_bad_sig.json(), {"status": "DROP"})

                    # Untrusted key -> DROP + rejected
                    e_rogue = await _make_entry_event(
                        stream_key="ops", version=1, signer=rogue_signer
                    )
                    r_rogue = await client.post(
                        "/events/ledger-entries",
                        json=e_rogue.model_dump(mode="json"),
                    )
                    self.assertEqual(r_rogue.json(), {"status": "DROP"})

                    # Spoofed app_id (even signed with time-tracker's key!) -> DROP + rejected
                    e_spoof = await _make_entry_event(
                        app_id="evil-app", stream_key="ops", version=1, signer=signer
                    )
                    r_spoof = await client.post(
                        "/events/ledger-entries",
                        json=e_spoof.model_dump(mode="json"),
                    )
                    self.assertEqual(r_spoof.json(), {"status": "DROP"})

                    # verified_days ledger is ignored (not work_types)
                    e_day = await _make_entry_event(
                        ledger_id="verified_days",
                        stream_key="alice",
                        version=1,
                        payload={"user": "alice", "entries": [["dev", 2, 8, 12]]},
                        signer=signer,
                    )
                    r_day = await client.post(
                        "/events/ledger-entries",
                        json=e_day.model_dump(mode="json"),
                    )
                    self.assertEqual(r_day.json(), {"status": "SUCCESS"})

                    # head_attestation is ignored
                    att_data = HeadAttestationData(
                        app_id="time-tracker",
                        ledger_id="work_types",
                        ledger_module_version=dapr_ledger.__version__,
                        attested_at=_utc_now_iso(),
                        heads=[StreamHead(stream_key="dev", version=2, entry_hash=e2.entry_hash)],
                    )
                    att_digest = canonical_attestation_digest(att_data)
                    att_sig = base64.b64encode(await signer.sign(att_digest)).decode("ascii")
                    att_event = HeadAttestationEvent(
                        event_id=att_digest.hex(),
                        attestation=att_data,
                        attestation_hash=att_digest.hex(),
                        key_id=signer.key_id,
                        algorithm=signer.algorithm,
                        signature=att_sig,
                    )
                    r_att = await client.post(
                        "/events/ledger-entries",
                        json=att_event.model_dump(mode="json"),
                    )
                    self.assertEqual(r_att.json(), {"status": "SUCCESS"})

                    # Check last-seen projection: only "dev" v2 ("Engineering"), no "ops" or "alice"
                    wt_list = await client.get("/work-types")
                    self.assertEqual(wt_list.status_code, 200)
                    body = wt_list.json()
                    self.assertEqual(body["count"], 1)
                    self.assertEqual(body["items"][0]["stream_key"], "dev")
                    self.assertEqual(body["items"][0]["version"], 2)
                    self.assertEqual(body["items"][0]["payload"]["label"], "Engineering")
                    self.assertTrue(body["items"][0]["verified"])
                    self.assertEqual(body["stats"]["accepted"], 2)
                    self.assertEqual(body["stats"]["stale"], 1)
                    self.assertEqual(body["stats"]["duplicates"], 1)
                    self.assertEqual(body["stats"]["forks_detected"], 1)
                    self.assertEqual(body["stats"]["rejected"], 4)

                    one = await client.get("/work-types/dev")
                    self.assertEqual(one.status_code, 200)
                    self.assertEqual(one.json()["version"], 2)

                    missing = await client.get("/work-types/ops")
                    self.assertEqual(missing.status_code, 404)

                    rejected = await client.get("/rejected")
                    self.assertEqual(rejected.status_code, 200)
                    self.assertEqual(len(rejected.json()), 4)
                    reasons_flat = [r for rec in rejected.json() for r in rec["reasons"]]
                    self.assertIn("unauthorized_app_id", reasons_flat)
                    self.assertIn("fork_detected:v2", reasons_flat)
                    self.assertTrue(any("signature" in r for r in reasons_flat))
                    self.assertTrue(any("key" in r for r in reasons_flat))

    async def test_allowlist_policy_reports_trusted_key_ids_and_rejects_unauthorized_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            trusted_signer = LocalSigner(
                root / "keys" / "trusted.pem",
                public_key_export_path=root / "public" / "trusted.pub.pem",
            )
            untrusted_signer = LocalSigner(
                root / "keys" / "untrusted.pem",
                public_key_export_path=root / "public" / "untrusted.pub.pem",
            )
            resolver = LocalPemKeyResolver(key_path=root / "public")
            policy = AllowlistPolicy(
                AllowlistConfig(
                    apps={
                        "time-tracker": AppAllowlistEntry(
                            ledgers=["work_types"],
                            key_ids=[trusted_signer.key_id],
                        )
                    },
                    allow_all_local=False,
                )
            )
            app = create_app(
                key_resolver=resolver,
                policy=policy,
                app_api_token="test-dapr-token",
            )

            async with app.router.lifespan_context(app):
                transport = httpx2.ASGITransport(app=app)
                async with httpx2.AsyncClient(
                    transport=transport,
                    base_url="http://mirror",
                    headers={"dapr-api-token": "test-dapr-token"},
                ) as client:
                    health = await client.get("/health")
                    self.assertEqual(health.status_code, 200)
                    self.assertEqual(health.json()["trusted_key_ids"], [trusted_signer.key_id])

                    bad_ev = await _make_entry_event(
                        stream_key="ops", version=1, signer=untrusted_signer
                    )
                    resp = await client.post(
                        "/events/ledger-entries",
                        json=bad_ev.model_dump(mode="json"),
                    )
                    self.assertEqual(resp.json(), {"status": "DROP"})

                    rejected = await client.get("/rejected")
                    self.assertEqual(len(rejected.json()), 1)
                    self.assertEqual(rejected.json()[0]["reasons"], ["unauthorized_key_id"])

    async def test_dapr_api_token_blocks_unauthenticated_requests(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tt_pub = root / "public" / "time-tracker.pub.pem"
            resolver = LocalPemKeyResolver(key_path=tt_pub)
            app = create_app(
                key_resolver=resolver,
                public_key_path=tt_pub,
                app_api_token="test-secret-token",
            )

            async with app.router.lifespan_context(app):
                transport = httpx2.ASGITransport(app=app)
                async with httpx2.AsyncClient(transport=transport, base_url="http://mirror") as client:
                    sub_missing = await client.get("/dapr/subscribe")
                    self.assertEqual(sub_missing.status_code, 401)

                    ev_wrong = await client.post(
                        "/events/ledger-entries",
                        json={},
                        headers={"dapr-api-token": "wrong"},
                    )
                    self.assertEqual(ev_wrong.status_code, 401)

                    sub_ok = await client.get(
                        "/dapr/subscribe",
                        headers={"dapr-api-token": "test-secret-token"},
                    )
                    self.assertEqual(sub_ok.status_code, 200)
                    self.assertEqual(sub_ok.json()[0]["topic"], "ledger-entries")


if __name__ == "__main__":
    unittest.main()
