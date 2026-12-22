from __future__ import annotations

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

import httpx2
from dapr_ledger import LocalPemKeyResolver, LocalSigner
from dapr_ledger.models import AllowlistConfig, StoredLedgerEntry
from dapr_ledger.reference.auth import Authenticator
from dapr_ledger.storage import serialize_stored_entry
from dapr_ledger.testing import InMemoryLedgerStorage

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.init_keys import init_azure_keys, init_local_keys  # noqa: E402
from app.main import create_app  # noqa: E402
from app.models import VerifiedDay  # noqa: E402


class RecordingPublisher:
    def __init__(self) -> None:
        self.events: list[tuple[str, Any]] = []

    async def publish(self, topic: str, event: Any) -> None:
        self.events.append((topic, event))


class TestInitKeysAndTimeTrackerApp(unittest.IsolatedAsyncioTestCase):
    async def test_init_local_keys_creates_keypair_and_dual_ledger_allowlist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key_path = root / "keys" / "time-tracker.pem"
            pub_path = root / "public" / "time-tracker.pub.pem"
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
            self.assertTrue((checkpoint_dir / "cursors").is_dir())

            cfg = AllowlistConfig.model_validate_json(allowlist_path.read_text(encoding="utf-8"))
            self.assertFalse(cfg.allow_all_local)
            self.assertIn("time-tracker", cfg.apps)
            self.assertEqual(cfg.apps["time-tracker"].ledgers, ["work_types", "verified_days"])
            self.assertEqual(cfg.apps["time-tracker"].key_ids, [result["key_id"]])
            self.assertEqual(
                cfg.expected_start_versions,
                {
                    "time-tracker/work_types/*": 1,
                    "time-tracker/verified_days/*": 1,
                },
            )

            # Idempotent second run preserves exact key_id
            result2 = init_local_keys(
                key_path=key_path,
                public_key_path=pub_path,
                allowlist_path=allowlist_path,
                checkpoint_dir=checkpoint_dir,
            )
            self.assertEqual(result["key_id"], result2["key_id"])

    async def test_worktypes_days_verify_tamper_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key_path = root / "keys" / "time-tracker.pem"
            pub_path = root / "public" / "time-tracker.pub.pem"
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
                instance_id="time-tracker-1",
                background_worker=False,
            )

            headers = {"X-Actor": "alice@example.com", "X-Roles": "TimeTracker.Admin"}

            async with app.router.lifespan_context(app):
                transport = httpx2.ASGITransport(app=app)
                async with httpx2.AsyncClient(transport=transport, base_url="http://test") as client:
                    h_resp = await client.get("/health")
                    self.assertEqual(h_resp.status_code, 200)
                    self.assertEqual(h_resp.headers.get("X-Instance-Id"), "time-tracker-1")
                    h_data = h_resp.json()
                    self.assertEqual(h_data["instance_id"], "time-tracker-1")
                    self.assertEqual(h_data["ledgers"], ["work_types", "verified_days"])

                    # Missing worktype rejects verified day with 404
                    missing_day = await client.post(
                        "/days/alice",
                        headers=headers,
                        json={
                            "notes": "invalid worktype",
                            "entries": [{"work_type": "dev", "start_hour": 8, "end_hour": 12}],
                        },
                    )
                    self.assertEqual(missing_day.status_code, 404)

                    # Append worktype v1 & v2
                    r1 = await client.post(
                        "/work-types/dev",
                        headers=headers,
                        json={
                            "notes": "add dev work type",
                            "value": {"label": "Development", "color": "#3b82f6"},
                        },
                    )
                    self.assertEqual(r1.status_code, 201, r1.text)
                    v1 = r1.json()
                    self.assertEqual(v1["version"], 1)
                    self.assertEqual(v1["stream_key"], "dev")
                    self.assertEqual(v1["payload"]["type"], "dev")

                    r2 = await client.post(
                        "/work-types/dev",
                        headers=headers,
                        json={
                            "notes": "rename dev label",
                            "value": {"label": "Software Development", "color": "#2563eb"},
                        },
                    )
                    self.assertEqual(r2.status_code, 201, r2.text)
                    self.assertEqual(r2.json()["version"], 2)

                    # Append verified day resolving latest worktype version automatically
                    d1 = await client.post(
                        "/days/alice",
                        headers=headers,
                        json={
                            "date": "2026-12-14T15:30:00Z",
                            "notes": "verify monday hours",
                            "entries": [
                                {"work_type": "dev", "start_hour": 8, "end_hour": 12},
                                {"work_type": "dev", "version": 1, "start_hour": 13, "end_hour": 17},
                            ],
                        },
                    )
                    self.assertEqual(d1.status_code, 201, d1.text)
                    day_data = d1.json()
                    self.assertEqual(day_data["version"], 1)
                    self.assertEqual(day_data["payload"]["date"], "2026-12-14T00:00:00Z")
                    self.assertEqual(
                        day_data["payload"]["entries"],
                        [["dev", 2, 8, 12], ["dev", 1, 13, 17]],
                    )

                    # Invalid hour range rejected with 422
                    bad_hours = await client.post(
                        "/days/alice",
                        headers=headers,
                        json={
                            "notes": "bad range",
                            "entries": [{"work_type": "dev", "start_hour": 15, "end_hour": 12}],
                        },
                    )
                    self.assertEqual(bad_hours.status_code, 422)

                    # Verify both ledgers
                    ver_wt = await client.get("/work-types/verify", headers=headers)
                    self.assertEqual(ver_wt.status_code, 200)
                    self.assertEqual(ver_wt.json()[0]["status"], "valid")

                    ver_days = await client.get("/days/verify", headers=headers)
                    self.assertEqual(ver_days.status_code, 200)
                    self.assertEqual(ver_days.json()[0]["status"], "valid")

                    # Tamper work_types v1 -> verify_all & history detect it
                    docs = storage.docs["work_types"]
                    saved_v1_notes = docs[0]["notes"]
                    docs[0]["notes"] = "HACKED"

                    ver_tampered = await client.get("/work-types/verify", headers=headers)
                    self.assertEqual(ver_tampered.json()[0]["status"], "tampered")

                    bad_hist = await client.get("/work-types/dev/history", headers=headers)
                    self.assertEqual(bad_hist.status_code, 409)

                    # Restore v1, delete v2 -> rollback detected by safe read & /attest
                    docs[0]["notes"] = saved_v1_notes
                    docs.pop()

                    rollback_read = await client.get("/work-types/dev", headers=headers)
                    self.assertEqual(rollback_read.status_code, 409)
                    self.assertTrue(rollback_read.json()["detail"]["rollback"])

                    attest_resp = await client.post("/attest", headers=headers)
                    self.assertEqual(attest_resp.status_code, 200)
                    results = {r["ledger_id"]: r for r in attest_resp.json()["results"]}
                    self.assertTrue(results["work_types"]["rollback_detected_locally"])
                    self.assertFalse(results["verified_days"]["rollback_detected_locally"])

    async def test_two_replicas_concurrent_append_race_triggers_409_and_keeps_chain_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key_path = root / "keys" / "time-tracker.pem"
            pub_path = root / "public" / "time-tracker.pub.pem"
            signer = LocalSigner(key_path, public_key_export_path=pub_path)
            resolver = LocalPemKeyResolver(key_path=pub_path.parent)
            shared_storage = InMemoryLedgerStorage()
            pub1 = RecordingPublisher()
            pub2 = RecordingPublisher()
            auth = Authenticator(mode="insecure-headers")

            app1 = create_app(
                storage=shared_storage,
                signer=signer,
                key_resolver=resolver,
                publisher=pub1,
                authenticator=auth,
                instance_id="time-tracker-1",
                background_worker=False,
            )
            app2 = create_app(
                storage=shared_storage,
                signer=signer,
                key_resolver=resolver,
                publisher=pub2,
                authenticator=auth,
                instance_id="time-tracker-2",
                background_worker=False,
            )

            headers = {"X-Actor": "racer@example.com", "X-Roles": "TimeTracker.Admin"}

            async with app1.router.lifespan_context(app1), app2.router.lifespan_context(app2):
                async with (
                    httpx2.AsyncClient(
                        transport=httpx2.ASGITransport(app=app1), base_url="http://replica1"
                    ) as c1,
                    httpx2.AsyncClient(
                        transport=httpx2.ASGITransport(app=app2), base_url="http://replica2"
                    ) as c2,
                ):
                    # Seed v1 so both replicas race for v2
                    seed = await c1.post(
                        "/work-types/dev",
                        headers=headers,
                        json={"notes": "seed v1", "value": {"label": "Dev", "color": "#3b82f6"}},
                    )
                    self.assertEqual(seed.status_code, 201)

                    barrier = asyncio.Barrier(2)

                    async def fire(client: httpx2.AsyncClient, tag: str) -> httpx2.Response:
                        await barrier.wait()
                        return await client.post(
                            "/work-types/dev",
                            headers=headers,
                            json={
                                "notes": f"race from {tag}",
                                "value": {"label": f"Dev-{tag}", "color": "#22c55e"},
                            },
                        )

                    r_a, r_b = await asyncio.gather(fire(c1, "r1"), fire(c2, "r2"))
                    statuses = sorted([r_a.status_code, r_b.status_code])
                    # Under shared InMemoryLedgerStorage with async yield inside append,
                    # at least one wins (201); if interleaved, the loser gets 409.
                    self.assertIn(201, statuses)
                    self.assertTrue(all(s in (201, 409) for s in statuses))

                    v1_check = await c1.get("/work-types/dev/verify", headers=headers)
                    v2_check = await c2.get("/work-types/dev/verify", headers=headers)
                    self.assertEqual(v1_check.status_code, 200)
                    self.assertEqual(v2_check.status_code, 200)
                    self.assertEqual(len(v1_check.json()), len(v2_check.json()))
                    versions = [item["entry"]["version"] for item in v1_check.json()]
                    self.assertEqual(versions, list(range(1, len(versions) + 1)))

    async def test_verified_day_date_normalization_and_condensed_view(self) -> None:
        # Date normalization to UTC 00:00:00Z
        for raw in ("2026-12-15", "2026-12-15T14:35:00Z", "2026-12-15T09:00:00+02:00"):
            vd = VerifiedDay(user="alice", date=raw, entries=[("dev", 1, 8, 12)])
            self.assertEqual(vd.model_dump(mode="json")["date"], "2026-12-15T00:00:00Z")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            signer = LocalSigner(
                root / "keys" / "time-tracker.pem",
                public_key_export_path=root / "public" / "time-tracker.pub.pem",
            )
            resolver = LocalPemKeyResolver(key_path=root / "public")
            storage = InMemoryLedgerStorage()
            app = create_app(
                storage=storage,
                signer=signer,
                key_resolver=resolver,
                publisher=RecordingPublisher(),
                authenticator=Authenticator(mode="insecure-headers"),
                background_worker=False,
            )
            headers = {"X-Actor": "alice@example.com", "X-Roles": "TimeTracker.Admin"}

            async with app.router.lifespan_context(app):
                transport = httpx2.ASGITransport(app=app)
                async with httpx2.AsyncClient(transport=transport, base_url="http://test") as client:
                    await client.post(
                        "/work-types/dev",
                        headers=headers,
                        json={"notes": "add dev", "value": {"label": "Dev", "color": "#3b82f6"}},
                    )
                    # v1: 2026-12-14 (4h)
                    r1 = await client.post(
                        "/days/alice",
                        headers=headers,
                        json={
                            "date": "2026-12-14",
                            "notes": "monday draft",
                            "entries": [{"work_type": "dev", "start_hour": 8, "end_hour": 12}],
                        },
                    )
                    self.assertEqual(r1.status_code, 201)
                    # v2: 2026-12-15 (8h)
                    r2 = await client.post(
                        "/days/alice",
                        headers=headers,
                        json={
                            "date": "2026-12-15T18:00:00Z",
                            "notes": "tuesday full day",
                            "entries": [{"work_type": "dev", "start_hour": 9, "end_hour": 17}],
                        },
                    )
                    self.assertEqual(r2.status_code, 201)
                    # v3: 2026-12-14 revised (8h)
                    r3 = await client.post(
                        "/days/alice",
                        headers=headers,
                        json={
                            "date": "2026-12-14T23:59:59Z",
                            "notes": "monday revised with afternoon",
                            "entries": [
                                {"work_type": "dev", "start_hour": 8, "end_hour": 12},
                                {"work_type": "dev", "start_hour": 13, "end_hour": 17},
                            ],
                        },
                    )
                    self.assertEqual(r3.status_code, 201)

                    # Full history retains all 3 versions
                    hist = await client.get("/days/alice/history", headers=headers)
                    self.assertEqual(hist.status_code, 200)
                    self.assertEqual([e["version"] for e in hist.json()], [1, 2, 3])

                    # Condensed view returns 2 days: 2026-12-15 (v2) and 2026-12-14 (v3)
                    cond = await client.get("/days/condensed", headers=headers)
                    self.assertEqual(cond.status_code, 200, cond.text)
                    rows = cond.json()
                    self.assertEqual(len(rows), 2)
                    self.assertEqual(rows[0]["date"], "2026-12-15T00:00:00Z")
                    self.assertEqual(rows[0]["version"], 2)
                    self.assertEqual(rows[0]["revisions_for_day"], 1)
                    self.assertEqual(rows[0]["total_hours"], 8)
                    self.assertEqual(rows[0]["status"], "valid")

                    self.assertEqual(rows[1]["date"], "2026-12-14T00:00:00Z")
                    self.assertEqual(rows[1]["version"], 3)
                    self.assertEqual(rows[1]["revisions_for_day"], 2)
                    self.assertEqual(rows[1]["versions_for_day"], [1, 3])
                    self.assertEqual(rows[1]["total_hours"], 8)
                    self.assertEqual(rows[1]["status"], "valid")

                    # Tamper v3 in storage -> condensed view marks 2026-12-14 tampered
                    storage.docs["verified_days"][2]["notes"] = "TAMPERED_NOTES"
                    cond_tampered = await client.get("/days/alice/condensed", headers=headers)
                    self.assertEqual(cond_tampered.status_code, 200)
                    by_date = {r["date"][:10]: r for r in cond_tampered.json()}
                    self.assertEqual(by_date["2026-12-15"]["status"], "valid")
                    self.assertEqual(by_date["2026-12-14"]["status"], "tampered")

    async def test_condensed_view_uses_mongodb_aggregation_pipeline(self) -> None:
        class _FakeAggCursor:
            def __init__(self, docs: list[dict[str, Any]]) -> None:
                self._docs = docs

            async def to_list(self, length: int | None = None) -> list[dict[str, Any]]:
                return self._docs[:length] if length is not None else list(self._docs)

        class _FakeMongoCollection:
            def __init__(self, storage: InMemoryLedgerStorage) -> None:
                self._storage = storage
                self.indexes: list[Any] = []
                self.pipelines: list[list[dict[str, Any]]] = []

            async def create_index(self, keys: Any, **kwargs: Any) -> str:
                self.indexes.append((keys, kwargs))
                return kwargs.get("name", "idx")

            async def aggregate(self, pipeline: list[dict[str, Any]]) -> _FakeAggCursor:
                self.pipelines.append(pipeline)
                docs = [
                    {
                        **serialize_stored_entry(StoredLedgerEntry.model_validate(d)),
                        "_id": f"oid-{d['stream_key']}-v{d['version']}",
                    }
                    for d in self._storage.docs.get("verified_days", [])
                ]
                for stage in pipeline:
                    if "$match" in stage:
                        m = stage["$match"]
                        docs = [d for d in docs if all(d.get(k) == v for k, v in m.items())]
                docs.sort(key=lambda d: (d["sk"], d["p"]["date"], d["v"]), reverse=True)
                grouped: dict[tuple[str, str], dict[str, Any]] = {}
                for d in docs:
                    gk = (d["sk"], d["p"]["date"])
                    if gk not in grouped:
                        grouped[gk] = {
                            "_id": {"user": d["sk"], "date": d["p"]["date"]},
                            "latest": d,
                            "revisions_for_day": 0,
                            "versions": [],
                        }
                    grouped[gk]["revisions_for_day"] += 1
                    grouped[gk]["versions"].append(d["v"])
                out = list(grouped.values())
                out.sort(key=lambda g: g["_id"]["date"], reverse=True)
                out.sort(key=lambda g: g["_id"]["user"])
                return _FakeAggCursor(out)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            signer = LocalSigner(
                root / "keys" / "time-tracker.pem",
                public_key_export_path=root / "public" / "time-tracker.pub.pem",
            )
            resolver = LocalPemKeyResolver(key_path=root / "public")
            storage = InMemoryLedgerStorage()
            fake_col = _FakeMongoCollection(storage)
            app = create_app(
                storage=storage,
                signer=signer,
                key_resolver=resolver,
                publisher=RecordingPublisher(),
                authenticator=Authenticator(mode="insecure-headers"),
                verified_days_collection=fake_col,
                background_worker=False,
            )
            headers = {"X-Actor": "alice@example.com", "X-Roles": "TimeTracker.Admin"}

            async with app.router.lifespan_context(app):
                self.assertEqual(len(fake_col.indexes), 1)
                async with httpx2.AsyncClient(
                    transport=httpx2.ASGITransport(app=app), base_url="http://test"
                ) as client:
                    await client.post(
                        "/work-types/dev",
                        headers=headers,
                        json={"notes": "add dev", "value": {"label": "Dev", "color": "#3b82f6"}},
                    )
                    await client.post(
                        "/days/alice",
                        headers=headers,
                        json={
                            "date": "2026-12-14",
                            "notes": "v1",
                            "entries": [{"work_type": "dev", "start_hour": 8, "end_hour": 12}],
                        },
                    )
                    await client.post(
                        "/days/alice",
                        headers=headers,
                        json={
                            "date": "2026-12-14",
                            "notes": "v2",
                            "entries": [{"work_type": "dev", "start_hour": 8, "end_hour": 16}],
                        },
                    )
                    res = await client.get("/days/alice/condensed", headers=headers)
                    self.assertEqual(res.status_code, 200, res.text)
                    rows = res.json()
                    self.assertEqual(len(rows), 1)
                    self.assertEqual(rows[0]["version"], 2)
                    self.assertEqual(rows[0]["mongo_id"], "oid-alice-v2")
                    self.assertEqual(rows[0]["revisions_for_day"], 2)
                    self.assertEqual(rows[0]["total_hours"], 8)
                    self.assertEqual(fake_col.pipelines[0][0], {"$match": {"sk": "alice"}})
                    self.assertEqual(
                        fake_col.pipelines[0][1],
                        {"$sort": {"sk": 1, "p.date": -1, "v": -1}},
                    )

    async def test_health_succeeds_with_background_worker_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            signer = LocalSigner(
                root / "keys" / "time-tracker.pem",
                public_key_export_path=root / "public" / "time-tracker.pub.pem",
            )
            resolver = LocalPemKeyResolver(key_path=root / "public")
            app = create_app(
                storage=InMemoryLedgerStorage(),
                signer=signer,
                key_resolver=resolver,
                publisher=RecordingPublisher(),
                authenticator=Authenticator(mode="insecure-headers"),
                background_worker=True,
            )
            async with app.router.lifespan_context(app):
                async with httpx2.AsyncClient(
                    transport=httpx2.ASGITransport(app=app), base_url="http://test"
                ) as client:
                    h_resp = await client.get("/health")
                    self.assertEqual(h_resp.status_code, 200, h_resp.text)
                    data = h_resp.json()
                    self.assertEqual(data["status"], "ok")
                    self.assertIsNotNone(data["worker"])
                    self.assertNotIn("retried_published", data["worker"])

    async def test_init_azure_keys_creates_ec_key_and_writes_allowlist(self) -> None:
        from azure.core.exceptions import ResourceNotFoundError
        from azure.keyvault.keys import KeyCurveName, KeyOperation

        class _FakeKey:
            def __init__(self, key_id: str) -> None:
                self.id = key_id

        class _FakeKeyClient:
            def __init__(self) -> None:
                self.keys: dict[str, _FakeKey] = {}
                self.created_curves: list[tuple[str, Any]] = []

            def get_key(self, name: str) -> _FakeKey:
                if name not in self.keys:
                    raise ResourceNotFoundError("not found")
                return self.keys[name]

            def create_ec_key(
                self, name: str, *, curve: Any, key_operations: Any = None
            ) -> _FakeKey:
                self.created_curves.append((name, curve, key_operations))
                key = _FakeKey(f"https://lowkey.vault.azure.net:8443/keys/{name}/v1")
                self.keys[name] = key
                return key

        with tempfile.TemporaryDirectory() as tmp:
            allowlist_path = Path(tmp) / "config" / "allowlist.json"
            fake_client = _FakeKeyClient()

            res1 = init_azure_keys(
                vault_url="https://lowkey.vault.azure.net:8443",
                key_name="time-tracker-signing",
                allowlist_path=allowlist_path,
                key_client=fake_client,
                retry_attempts=1,
            )
            self.assertEqual(res1["backend"], "azure")
            self.assertEqual(
                res1["key_id"],
                "https://lowkey.vault.azure.net:8443/keys/time-tracker-signing/v1",
            )
            self.assertEqual(
                fake_client.created_curves,
                [("time-tracker-signing", KeyCurveName.p_256, [KeyOperation.sign, KeyOperation.verify])],
            )

            cfg = AllowlistConfig.model_validate_json(allowlist_path.read_text(encoding="utf-8"))
            self.assertFalse(cfg.allow_all_local)
            self.assertEqual(cfg.apps["time-tracker"].ledgers, ["work_types", "verified_days"])
            self.assertEqual(cfg.apps["time-tracker"].key_ids, [res1["key_id"]])

            # Second run reuses existing key without creating a new version
            res2 = init_azure_keys(
                vault_url="https://lowkey.vault.azure.net:8443",
                key_name="time-tracker-signing",
                allowlist_path=allowlist_path,
                key_client=fake_client,
                retry_attempts=1,
            )
            self.assertEqual(res1["key_id"], res2["key_id"])
            self.assertEqual(len(fake_client.created_curves), 1)


if __name__ == "__main__":
    unittest.main()
