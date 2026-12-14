from __future__ import annotations

import base64
import inspect
import json
import os
import tempfile
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import dapr_ledger
import httpx2
from dapr_ledger import DaprEventPublisher, LocalSigner
from dapr_ledger.models import LedgerEntryAppendedEvent, LedgerEntryData
from dapr_ledger.publisher import EventPublisher
from dapr_ledger.verification import canonical_entry_digest, utc_now_iso
from fastapi import FastAPI, HTTPException, Request, status
from pydantic import BaseModel, Field

EVENTS_STATE_KEY = "chaos:events:recent"
SNAPSHOTS_INDEX_KEY = "chaos:snapshots:index"


def _snapshot_key(stream_key: str, version: int) -> str:
    return f"chaos:snapshot:{stream_key}:{version}"


class TamperValueRequest(BaseModel):
    stream_key: str = Field(..., min_length=1)
    version: int = Field(..., ge=1)
    tampered_notes: str = "ILLEGALLY_MODIFIED_BY_CHAOS"
    tampered_rate_limit_rps: float | None = None
    tampered_maintenance_mode: bool | None = None


class TamperChainRequest(BaseModel):
    stream_key: str = Field(..., min_length=1)
    version: int = Field(..., ge=1)


class RollbackRequest(BaseModel):
    stream_key: str = Field(..., min_length=1)
    count: int = Field(default=1, ge=1, le=20)


class RevertRequest(BaseModel):
    stream_key: str = Field(..., min_length=1)
    version: int = Field(..., ge=1)


class AttackStreamRequest(BaseModel):
    stream_key: str = Field(..., min_length=1)


class SpoofAppAttackRequest(BaseModel):
    stream_key: str = Field(..., min_length=1)
    spoofed_app_id: str = Field(default="evil-app", min_length=1)


class VersionGapAttackRequest(BaseModel):
    stream_key: str = Field(..., min_length=1)
    skip: int = Field(default=2, ge=2, le=50)


class DaprStateClient:
    def __init__(self, dapr_http_url: str, store_name: str = "statestore") -> None:
        self.base_url = f"{dapr_http_url.rstrip('/')}/v1.0/state/{store_name}"

    async def get(self, key: str) -> Any | None:
        async with httpx2.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{self.base_url}/{key}")
            if resp.status_code == 204 or not resp.content:
                return None
            resp.raise_for_status()
            return resp.json()

    async def set(self, key: str, value: Any) -> None:
        async with httpx2.AsyncClient(timeout=5.0) as client:
            resp = await client.post(self.base_url, json=[{"key": key, "value": value}])
            resp.raise_for_status()

    async def delete(self, key: str) -> None:
        async with httpx2.AsyncClient(timeout=5.0) as client:
            resp = await client.delete(f"{self.base_url}/{key}")
            resp.raise_for_status()


def _default_payload(stream_key: str, *, maintenance_mode: bool = False) -> dict[str, Any]:
    return {
        "key": stream_key,
        "enabled": True,
        "log_level": "INFO",
        "max_retries": 3,
        "rate_limit_rps": 100.0,
        "maintenance_mode": maintenance_mode,
    }


async def sign_entry_event(
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    version: int,
    prev_hash: str | None,
    payload: dict[str, Any],
    actor: str,
    notes: str,
    signer: LocalSigner,
    corrupt_signature: bool = False,
) -> LedgerEntryAppendedEvent:
    """Build and sign a LedgerEntryAppendedEvent compatible with dapr-ledger."""
    entry_data = LedgerEntryData(
        app_id=app_id,
        ledger_id=ledger_id,
        ledger_module_version=dapr_ledger.__version__,
        stream_key=stream_key,
        version=version,
        actor=actor,
        notes=notes,
        timestamp=utc_now_iso(),
        prev_hash=prev_hash,
        payload=payload,
    )
    digest = canonical_entry_digest(entry_data)
    sig_bytes = bytearray(await signer.sign(digest))
    if corrupt_signature:
        sig_bytes[0] ^= 0xFF
    return LedgerEntryAppendedEvent(
        event_version=1,
        event_id=digest.hex(),
        entry=entry_data,
        entry_hash=digest.hex(),
        key_id=signer.key_id,
        algorithm=signer.algorithm,
        signature=base64.b64encode(bytes(sig_bytes)).decode("ascii"),
    )


async def build_bad_signature_event(
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    latest_doc: dict[str, Any] | None,
    signer: LocalSigner,
) -> LedgerEntryAppendedEvent:
    version = int(latest_doc["version"]) + 1 if latest_doc else 1
    prev_hash = str(latest_doc["entry_hash"]) if latest_doc else None
    return await sign_entry_event(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        version=version,
        prev_hash=prev_hash,
        payload=_default_payload(stream_key, maintenance_mode=True),
        actor="chaos@evil.local",
        notes="CHAOS_BAD_SIGNATURE",
        signer=signer,
        corrupt_signature=True,
    )


async def build_untrusted_key_event(
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    latest_doc: dict[str, Any] | None,
) -> LedgerEntryAppendedEvent:
    version = int(latest_doc["version"]) + 1 if latest_doc else 1
    prev_hash = str(latest_doc["entry_hash"]) if latest_doc else None
    with tempfile.TemporaryDirectory() as tmp:
        rogue_signer = LocalSigner(Path(tmp) / "rogue.pem")
        return await sign_entry_event(
            app_id=app_id,
            ledger_id=ledger_id,
            stream_key=stream_key,
            version=version,
            prev_hash=prev_hash,
            payload=_default_payload(stream_key, maintenance_mode=True),
            actor="rogue@evil.local",
            notes="CHAOS_UNTRUSTED_KEY",
            signer=rogue_signer,
        )


async def build_spoof_app_event(
    *,
    spoofed_app_id: str,
    ledger_id: str,
    stream_key: str,
    latest_doc: dict[str, Any] | None,
    signer: LocalSigner,
) -> LedgerEntryAppendedEvent:
    version = int(latest_doc["version"]) + 1 if latest_doc else 1
    prev_hash = str(latest_doc["entry_hash"]) if latest_doc else None
    return await sign_entry_event(
        app_id=spoofed_app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        version=version,
        prev_hash=prev_hash,
        payload=_default_payload(stream_key),
        actor="spoof@evil.local",
        notes=f"CHAOS_SPOOF_APP:{spoofed_app_id}",
        signer=signer,
    )


async def build_version_gap_event(
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    latest_doc: dict[str, Any] | None,
    skip: int,
    signer: LocalSigner,
) -> LedgerEntryAppendedEvent:
    base_version = int(latest_doc["version"]) if latest_doc else 0
    version = base_version + skip
    prev_hash = str(latest_doc["entry_hash"]) if latest_doc else "0" * 64
    return await sign_entry_event(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        version=version,
        prev_hash=prev_hash,
        payload=_default_payload(stream_key),
        actor="chaos@outoforder.local",
        notes=f"CHAOS_VERSION_GAP:v{version}",
        signer=signer,
    )


async def build_fork_event(
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    latest_doc: dict[str, Any],
    signer: LocalSigner,
) -> LedgerEntryAppendedEvent:
    forked_payload = dict(latest_doc.get("payload") or _default_payload(stream_key))
    forked_payload["key"] = stream_key
    forked_payload["maintenance_mode"] = not bool(forked_payload.get("maintenance_mode", False))
    forked_payload["rate_limit_rps"] = 1.0 if forked_payload.get("rate_limit_rps") != 1.0 else 2.0
    return await sign_entry_event(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        version=int(latest_doc["version"]),
        prev_hash=latest_doc.get("prev_hash"),
        payload=forked_payload,
        actor="compromised-signer@chaos.local",
        notes="CHAOS_SIGNED_FORK",
        signer=signer,
    )


async def build_bad_prev_hash_event(
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    latest_doc: dict[str, Any],
    signer: LocalSigner,
) -> LedgerEntryAppendedEvent:
    return await sign_entry_event(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        version=int(latest_doc["version"]) + 1,
        prev_hash="0" * 64,
        payload=_default_payload(stream_key, maintenance_mode=True),
        actor="compromised-signer@chaos.local",
        notes="CHAOS_BAD_PREV_HASH",
        signer=signer,
    )


def create_app(
    *,
    collection: Any = None,
    state_client: Any = None,
    publisher: EventPublisher | None = None,
    signing_key_path: Path | None = None,
) -> FastAPI:
    """Create the ledger-chaos FastAPI application."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        mongo_client: Any = None
        resolved_col = collection
        collection_name = os.getenv("LEDGER_COLLECTION", "app_config_ledger")
        if resolved_col is None:
            from pymongo import AsyncMongoClient

            mongo_uri = os.getenv("MONGO_URI", "mongodb://mongodb:27017/")
            mongo_db = os.getenv("MONGO_DB", "hello_dapr")
            mongo_client = AsyncMongoClient(mongo_uri)
            resolved_col = mongo_client[mongo_db][collection_name]

        dapr_url = os.getenv("DAPR_HTTP_URL", "http://localhost:3500")
        pubsub_name = os.getenv("DAPR_PUBSUB_NAME", "pubsub")
        statestore_name = os.getenv("DAPR_STATESTORE_NAME", "statestore")
        ledger_topic = os.getenv("LEDGER_TOPIC", "ledger-entries")
        target_app_id = os.getenv("TARGET_APP_ID", "config-ledger")

        resolved_publisher = publisher or DaprEventPublisher(
            dapr_http_url=dapr_url,
            pubsub_name=pubsub_name,
        )
        resolved_state = state_client or DaprStateClient(
            dapr_http_url=dapr_url,
            store_name=statestore_name,
        )

        app.state.mongo_client = mongo_client
        app.state.collection = resolved_col
        app.state.target_app_id = target_app_id
        app.state.target_ledger_id = collection_name
        app.state.ledger_topic = ledger_topic
        app.state.pubsub_name = pubsub_name
        app.state.state = resolved_state
        app.state.publisher = resolved_publisher
        app.state.signing_key_path = signing_key_path or Path(
            os.getenv("SIGNING_KEY_PATH", "/data/keys/config-ledger.pem")
        )
        app.state.cached_signer = None
        try:
            yield
        finally:
            if publisher is None:
                close_pub = getattr(resolved_publisher, "close", None)
                if callable(close_pub):
                    res = close_pub()
                    if inspect.isawaitable(res):
                        await res
            if mongo_client is not None:
                res = mongo_client.close()
                if inspect.isawaitable(res):
                    await res

    app = FastAPI(
        title="ledger-chaos",
        description="Consumes dapr-ledger events via Dapr Pub/Sub and performs reversible tampering & checkpointer attacks.",
        version=dapr_ledger.__version__,
        lifespan=lifespan,
    )

    def _get_compromised_signer(request: Request) -> LocalSigner:
        cached = request.app.state.cached_signer
        if cached is not None:
            return cached
        key_path: Path = request.app.state.signing_key_path
        if not key_path.exists():
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=f"Signing key not found at {key_path}",
            )
        signer = LocalSigner(key_path)
        request.app.state.cached_signer = signer
        return signer

    @app.get("/health")
    async def health():
        return {"status": "ok", "service": "ledger-chaos", "dapr_ledger_version": dapr_ledger.__version__}

    @app.get("/dapr/subscribe")
    async def dapr_subscribe(request: Request):
        return [
            {
                "pubsubname": request.app.state.pubsub_name,
                "topic": request.app.state.ledger_topic,
                "route": "/events/ledger-entries",
            }
        ]

    @app.post("/events/ledger-entries")
    async def on_ledger_entry(request: Request):
        body = await request.json()
        payload = body.get("data", body) if isinstance(body, dict) else body
        if not isinstance(payload, dict):
            return {"status": "DROP"}

        event_type = payload.get("event_type", "ledger_entry_appended")
        target_app_id = request.app.state.target_app_id
        target_ledger_id = request.app.state.target_ledger_id

        if event_type == "head_attestation":
            att = payload.get("attestation") if isinstance(payload.get("attestation"), dict) else {}
            if att.get("app_id") != target_app_id or att.get("ledger_id") != target_ledger_id:
                return {"status": "SUCCESS", "ignored": True}
            record = {
                "event_type": "head_attestation",
                "received_at": datetime.now(timezone.utc).isoformat(),
                "event_id": payload.get("event_id"),
                "attested_at": att.get("attested_at"),
                "heads": att.get("heads", []),
                "key_id": payload.get("key_id"),
            }
        else:
            entry = payload.get("entry") if isinstance(payload.get("entry"), dict) else {}
            if entry.get("app_id") != target_app_id or entry.get("ledger_id") != target_ledger_id:
                return {"status": "SUCCESS", "ignored": True}
            record = {
                "event_type": "ledger_entry_appended",
                "received_at": datetime.now(timezone.utc).isoformat(),
                "stream_key": entry.get("stream_key"),
                "version": entry.get("version"),
                "actor": entry.get("actor"),
                "notes": entry.get("notes"),
                "entry_hash": payload.get("entry_hash"),
                "event_id": payload.get("event_id"),
                "key_id": payload.get("key_id"),
            }

        event_id = record.get("event_id")
        state: DaprStateClient = request.app.state.state
        events: list[dict[str, Any]] = (await state.get(EVENTS_STATE_KEY)) or []
        if event_id and any(
            e.get("event_id") == event_id and e.get("event_type") == record["event_type"]
            for e in events
        ):
            return {"status": "SUCCESS", "duplicate": True}

        events.insert(0, record)
        events = events[:50]
        await state.set(EVENTS_STATE_KEY, events)
        return {"status": "SUCCESS"}

    @app.get("/events")
    async def list_events(request: Request):
        state: DaprStateClient = request.app.state.state
        return (await state.get(EVENTS_STATE_KEY)) or []

    @app.get("/snapshots")
    async def list_snapshots(request: Request):
        state: DaprStateClient = request.app.state.state
        return (await state.get(SNAPSHOTS_INDEX_KEY)) or []

    @app.get("/ledger")
    async def list_ledger_history(request: Request):
        """Return all streams and their entries from MongoDB, plus any active tamper/rollback snapshots."""
        col = request.app.state.collection
        state: DaprStateClient = request.app.state.state
        snapshots: list[dict[str, Any]] = (await state.get(SNAPSHOTS_INDEX_KEY)) or []
        snap_by_key_ver = {(s["stream_key"], s["version"]): s for s in snapshots}

        db_keys = await col.distinct("stream_key")
        all_keys = sorted(set(db_keys) | {s["stream_key"] for s in snapshots})
        out: list[dict[str, Any]] = []
        for stream_key in all_keys:
            docs = await col.find({"stream_key": stream_key}, sort=[("version", 1)]).to_list(
                length=None
            )
            seen_versions: set[int] = set()
            entries: list[dict[str, Any]] = []
            for doc in docs:
                clean = dict(doc)
                clean.pop("_id", None)
                ver = int(clean.get("version", 0))
                seen_versions.add(ver)
                snap_meta = snap_by_key_ver.get((stream_key, ver))
                clean["has_snapshot"] = snap_meta is not None
                clean["snapshot_kind"] = snap_meta.get("kind") if snap_meta else None
                clean["deleted_from_db"] = False
                entries.append(clean)

            for (sk, ver), snap_meta in sorted(snap_by_key_ver.items()):
                if sk == stream_key and ver not in seen_versions:
                    entries.append(
                        {
                            "stream_key": stream_key,
                            "version": ver,
                            "actor": "(deleted by rollback)",
                            "notes": "Rolled back from MongoDB — revert available",
                            "prev_hash": None,
                            "payload": {},
                            "has_snapshot": True,
                            "snapshot_kind": snap_meta.get("kind", "deleted"),
                            "deleted_from_db": True,
                        }
                    )
            entries.sort(key=lambda item: int(item.get("version", 0)))
            out.append({"stream_key": stream_key, "entries": entries})
        return out

    async def _ensure_snapshot(
        request: Request, stream_key: str, version: int, *, kind: str = "mutated"
    ) -> dict[str, Any]:
        col = request.app.state.collection
        state: DaprStateClient = request.app.state.state

        doc = await col.find_one({"stream_key": stream_key, "version": version})
        if doc is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"LedgerEntry {stream_key!r} v{version} not found",
            )

        snap_key = _snapshot_key(stream_key, version)
        existing = await state.get(snap_key)
        if existing is None:
            clean_doc = dict(doc)
            clean_doc.pop("_id", None)
            await state.set(snap_key, {"kind": kind, "raw_json": json.dumps(clean_doc)})

            index: list[dict[str, Any]] = (await state.get(SNAPSHOTS_INDEX_KEY)) or []
            if not any(
                item["stream_key"] == stream_key and item["version"] == version for item in index
            ):
                index.append(
                    {
                        "stream_key": stream_key,
                        "version": version,
                        "kind": kind,
                        "snapshotted_at": datetime.now(timezone.utc).isoformat(),
                    }
                )
                await state.set(SNAPSHOTS_INDEX_KEY, index)
            return clean_doc
        return (
            json.loads(existing["raw_json"])
            if isinstance(existing, dict) and "raw_json" in existing
            else existing
        )

    @app.post("/chaos/tamper-value")
    async def tamper_value(req: TamperValueRequest, request: Request):
        original = await _ensure_snapshot(request, req.stream_key, req.version, kind="mutated")
        new_payload = dict(original["payload"])
        if req.tampered_rate_limit_rps is not None:
            new_payload["rate_limit_rps"] = req.tampered_rate_limit_rps
        new_payload["maintenance_mode"] = (
            req.tampered_maintenance_mode if req.tampered_maintenance_mode is not None else True
        )

        await request.app.state.collection.update_one(
            {"stream_key": req.stream_key, "version": req.version},
            {"$set": {"payload": new_payload, "notes": req.tampered_notes}},
        )
        return {
            "action": "tamper-value",
            "stream_key": req.stream_key,
            "version": req.version,
            "tampered_payload": new_payload,
            "tampered_notes": req.tampered_notes,
        }

    @app.post("/chaos/tamper-chain")
    async def tamper_chain(req: TamperChainRequest, request: Request):
        await _ensure_snapshot(request, req.stream_key, req.version, kind="mutated")
        corrupted_prev = "corrupted-prev-hash-deadbeef"
        await request.app.state.collection.update_one(
            {"stream_key": req.stream_key, "version": req.version},
            {"$set": {"prev_hash": corrupted_prev}},
        )
        return {
            "action": "tamper-chain",
            "stream_key": req.stream_key,
            "version": req.version,
            "corrupted_prev_hash": corrupted_prev,
        }

    @app.post("/chaos/rollback")
    async def rollback_stream(req: RollbackRequest, request: Request):
        col = request.app.state.collection
        docs = await col.find(
            {"stream_key": req.stream_key}, sort=[("version", -1)], limit=req.count
        ).to_list(length=req.count)
        if not docs:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No entries found for stream {req.stream_key!r}",
            )

        deleted_versions: list[int] = []
        newest_ts: str | None = None
        for doc in docs:
            ver = int(doc["version"])
            if newest_ts is None:
                newest_ts = str(doc.get("timestamp", ""))
            await _ensure_snapshot(request, req.stream_key, ver, kind="deleted")
            await col.delete_one({"stream_key": req.stream_key, "version": ver})
            deleted_versions.append(ver)

        deleted_versions.sort()
        return {
            "action": "rollback",
            "stream_key": req.stream_key,
            "deleted_versions": deleted_versions,
            "newest_deleted_timestamp": newest_ts,
            "expected_checkpointer_effect": "Trigger /configs/attest (after ATTESTATION_CLOCK_SKEW_SECONDS) so checkpointer detects rollback_detected and HALTS stream.",
        }

    @app.post("/chaos/revert")
    async def revert_entry(req: RevertRequest, request: Request):
        state: DaprStateClient = request.app.state.state
        snap_key = _snapshot_key(req.stream_key, req.version)
        snap_payload = await state.get(snap_key)
        if snap_payload is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No TamperSnapshot found for {req.stream_key!r} v{req.version}",
            )
        kind = snap_payload.get("kind", "mutated") if isinstance(snap_payload, dict) else "mutated"
        original = (
            json.loads(snap_payload["raw_json"])
            if isinstance(snap_payload, dict) and "raw_json" in snap_payload
            else snap_payload
        )

        col = request.app.state.collection
        if kind == "deleted":
            existing_doc = await col.find_one({"stream_key": req.stream_key, "version": req.version})
            if existing_doc is None:
                await col.insert_one(original)
            else:
                await col.replace_one({"stream_key": req.stream_key, "version": req.version}, original)
        else:
            await col.replace_one(
                {"stream_key": req.stream_key, "version": req.version},
                original,
            )
        await state.delete(snap_key)

        index: list[dict[str, Any]] = (await state.get(SNAPSHOTS_INDEX_KEY)) or []
        index = [
            item
            for item in index
            if not (item["stream_key"] == req.stream_key and item["version"] == req.version)
        ]
        await state.set(SNAPSHOTS_INDEX_KEY, index)

        return {
            "action": "revert",
            "stream_key": req.stream_key,
            "version": req.version,
            "kind": kind,
            "restored": True,
        }

    async def _latest_doc(request: Request, stream_key: str) -> dict[str, Any] | None:
        doc = await request.app.state.collection.find_one(
            {"stream_key": stream_key}, sort=[("version", -1)]
        )
        if doc is None:
            return None
        clean = dict(doc)
        clean.pop("_id", None)
        return clean

    async def _publish_attack(
        request: Request,
        *,
        action: str,
        event: LedgerEntryAppendedEvent,
        expected_effect: str,
    ) -> dict[str, Any]:
        publisher: EventPublisher = request.app.state.publisher
        await publisher.publish(request.app.state.ledger_topic, event)
        return {
            "action": action,
            "stream_key": event.entry.stream_key,
            "version": event.entry.version,
            "app_id": event.entry.app_id,
            "key_id": event.key_id,
            "event_id": event.event_id,
            "expected_checkpointer_effect": expected_effect,
        }

    @app.post("/chaos/attack/bad-signature")
    async def attack_bad_signature(req: AttackStreamRequest, request: Request):
        signer = _get_compromised_signer(request)
        latest = await _latest_doc(request, req.stream_key)
        event = await build_bad_signature_event(
            app_id=request.app.state.target_app_id,
            ledger_id=request.app.state.target_ledger_id,
            stream_key=req.stream_key,
            latest_doc=latest,
            signer=signer,
        )
        return await _publish_attack(
            request,
            action="attack:bad-signature",
            event=event,
            expected_effect="DROP + non-halting signature_invalid incident",
        )

    @app.post("/chaos/attack/untrusted-key")
    async def attack_untrusted_key(req: AttackStreamRequest, request: Request):
        latest = await _latest_doc(request, req.stream_key)
        event = await build_untrusted_key_event(
            app_id=request.app.state.target_app_id,
            ledger_id=request.app.state.target_ledger_id,
            stream_key=req.stream_key,
            latest_doc=latest,
        )
        return await _publish_attack(
            request,
            action="attack:untrusted-key",
            event=event,
            expected_effect="DROP + non-halting unauthorized_key incident",
        )

    @app.post("/chaos/attack/spoof-app")
    async def attack_spoof_app(req: SpoofAppAttackRequest, request: Request):
        signer = _get_compromised_signer(request)
        latest = await _latest_doc(request, req.stream_key)
        event = await build_spoof_app_event(
            spoofed_app_id=req.spoofed_app_id,
            ledger_id=request.app.state.target_ledger_id,
            stream_key=req.stream_key,
            latest_doc=latest,
            signer=signer,
        )
        return await _publish_attack(
            request,
            action="attack:spoof-app",
            event=event,
            expected_effect="DROP + non-halting unauthorized_app incident",
        )

    @app.post("/chaos/attack/version-gap")
    async def attack_version_gap(req: VersionGapAttackRequest, request: Request):
        signer = _get_compromised_signer(request)
        latest = await _latest_doc(request, req.stream_key)
        event = await build_version_gap_event(
            app_id=request.app.state.target_app_id,
            ledger_id=request.app.state.target_ledger_id,
            stream_key=req.stream_key,
            latest_doc=latest,
            skip=req.skip,
            signer=signer,
        )
        return await _publish_attack(
            request,
            action="attack:version-gap",
            event=event,
            expected_effect="RETRY (gaps_deferred++), then version_gap_timeout + /readyz degraded after GAP_TIMEOUT_SECONDS",
        )

    @app.post("/chaos/attack/fork")
    async def attack_fork(req: AttackStreamRequest, request: Request):
        latest = await _latest_doc(request, req.stream_key)
        if latest is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Stream {req.stream_key!r} must have at least 1 entry before forking",
            )
        signer = _get_compromised_signer(request)
        event = await build_fork_event(
            app_id=request.app.state.target_app_id,
            ledger_id=request.app.state.target_ledger_id,
            stream_key=req.stream_key,
            latest_doc=latest,
            signer=signer,
        )
        return await _publish_attack(
            request,
            action="attack:fork",
            event=event,
            expected_effect="DROP + fork_detected incident + STREAM HALTED",
        )

    @app.post("/chaos/attack/bad-prev-hash")
    async def attack_bad_prev_hash(req: AttackStreamRequest, request: Request):
        latest = await _latest_doc(request, req.stream_key)
        if latest is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Stream {req.stream_key!r} must have at least 1 entry before bad-prev-hash attack",
            )
        signer = _get_compromised_signer(request)
        event = await build_bad_prev_hash_event(
            app_id=request.app.state.target_app_id,
            ledger_id=request.app.state.target_ledger_id,
            stream_key=req.stream_key,
            latest_doc=latest,
            signer=signer,
        )
        return await _publish_attack(
            request,
            action="attack:bad-prev-hash",
            event=event,
            expected_effect="DROP + prev_hash_mismatch incident + STREAM HALTED",
        )

    return app


app = create_app()
