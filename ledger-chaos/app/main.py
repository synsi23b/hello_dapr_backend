from __future__ import annotations

import asyncio
import base64
import inspect
import json
import os
import tempfile
import time
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import dapr_ledger
import httpx2
from dapr_ledger import DaprEventPublisher, LocalSigner
from dapr_ledger.models import LedgerEntryAppendedEvent, LedgerEntryData
from dapr_ledger.publisher import EventPublisher
from dapr_ledger.signing import Signer
from dapr_ledger.storage import PublishCursor, deserialize_stored_entry, stored_entry_to_dict
from dapr_ledger.verification import canonical_entry_digest
from fastapi import FastAPI, HTTPException, Request, status
from pydantic import BaseModel, Field

EVENTS_STATE_KEY = "chaos:events:recent"
SNAPSHOTS_INDEX_KEY = "chaos:snapshots:index"


def _utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _snapshot_key(ledger_id: str, stream_key: str, version: int) -> str:
    return f"chaos:snapshot:{ledger_id}:{stream_key}:{version}"


class TamperValueRequest(BaseModel):
    ledger_id: str = Field(default="work_types", min_length=1)
    stream_key: str = Field(..., min_length=1)
    version: int = Field(..., ge=1)
    tampered_notes: str = "ILLEGALLY_MODIFIED_BY_CHAOS"
    tampered_label: str | None = None
    tampered_color: str | None = None
    tampered_end_hour: int | None = Field(default=None, ge=1, le=24)


class TamperChainRequest(BaseModel):
    ledger_id: str = Field(default="work_types", min_length=1)
    stream_key: str = Field(..., min_length=1)
    version: int = Field(..., ge=1)


class RollbackRequest(BaseModel):
    ledger_id: str = Field(default="work_types", min_length=1)
    stream_key: str = Field(..., min_length=1)
    count: int = Field(default=1, ge=1, le=20)


class RevertRequest(BaseModel):
    ledger_id: str = Field(default="work_types", min_length=1)
    stream_key: str = Field(..., min_length=1)
    version: int = Field(..., ge=1)


class AttackStreamRequest(BaseModel):
    ledger_id: str = Field(default="work_types", min_length=1)
    stream_key: str = Field(..., min_length=1)


class SpoofAppAttackRequest(BaseModel):
    ledger_id: str = Field(default="work_types", min_length=1)
    stream_key: str = Field(..., min_length=1)
    spoofed_app_id: str = Field(default="evil-app", min_length=1)


class VersionGapAttackRequest(BaseModel):
    ledger_id: str = Field(default="work_types", min_length=1)
    stream_key: str = Field(..., min_length=1)
    skip: int = Field(default=2, ge=2, le=50)


class RaceConditionRequest(BaseModel):
    ledger_id: Literal["work_types", "verified_days"] = "work_types"
    stream_key: str = Field(default="dev", min_length=1, max_length=128)
    mode: Literal["simultaneous_conflict", "retry_storm"] = "simultaneous_conflict"
    rounds: int = Field(default=3, ge=1, le=20)
    concurrency_per_replica: int = Field(default=2, ge=1, le=10)
    total_writes_per_replica: int = Field(default=4, ge=1, le=20)
    actor: str = Field(default="race-coordinator@chaos.local", min_length=1, max_length=256)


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


def _today_midnight_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(hour=0, minute=0, second=0, microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _default_payload(ledger_id: str, stream_key: str, *, chaos_tag: str = "CHAOS") -> dict[str, Any]:
    if ledger_id == "verified_days":
        return {
            "user": stream_key,
            "date": _today_midnight_iso(),
            "entries": [["dev", 1, 9, 17]],
        }
    return {
        "type": stream_key,
        "label": f"{chaos_tag} {stream_key}",
        "color": "#ef4444",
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
    signer: Signer,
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
        timestamp=_utc_now_iso(),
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
    signer: Signer,
) -> LedgerEntryAppendedEvent:
    version = int(latest_doc["version"]) + 1 if latest_doc else 1
    prev_hash = str(latest_doc["entry_hash"]) if latest_doc else None
    return await sign_entry_event(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        version=version,
        prev_hash=prev_hash,
        payload=_default_payload(ledger_id, stream_key, chaos_tag="BAD_SIG"),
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
            payload=_default_payload(ledger_id, stream_key, chaos_tag="UNTRUSTED"),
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
    signer: Signer,
) -> LedgerEntryAppendedEvent:
    version = int(latest_doc["version"]) + 1 if latest_doc else 1
    prev_hash = str(latest_doc["entry_hash"]) if latest_doc else None
    return await sign_entry_event(
        app_id=spoofed_app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        version=version,
        prev_hash=prev_hash,
        payload=_default_payload(ledger_id, stream_key, chaos_tag="SPOOF"),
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
    signer: Signer,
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
        payload=_default_payload(ledger_id, stream_key, chaos_tag="GAP"),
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
    signer: Signer,
) -> LedgerEntryAppendedEvent:
    forked_payload = dict(latest_doc.get("payload") or _default_payload(ledger_id, stream_key))
    if ledger_id == "verified_days":
        forked_payload["user"] = stream_key
        forked_payload.setdefault("date", _today_midnight_iso())
        raw_entries = list(forked_payload.get("entries") or [["dev", 1, 9, 17]])
        first = list(raw_entries[0])
        first[3] = 22 if first[3] != 22 else 21
        raw_entries[0] = first
        forked_payload["entries"] = raw_entries
    else:
        forked_payload["type"] = stream_key
        forked_payload["label"] = (
            "FORKED_WORK_TYPE"
            if forked_payload.get("label") != "FORKED_WORK_TYPE"
            else "FORKED_WORK_TYPE_ALT"
        )
        forked_payload["color"] = "#dc2626" if forked_payload.get("color") != "#dc2626" else "#f59e0b"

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
    signer: Signer,
) -> LedgerEntryAppendedEvent:
    return await sign_entry_event(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        version=int(latest_doc["version"]) + 1,
        prev_hash="0" * 64,
        payload=_default_payload(ledger_id, stream_key, chaos_tag="BAD_PREV_HASH"),
        actor="compromised-signer@chaos.local",
        notes="CHAOS_BAD_PREV_HASH",
        signer=signer,
    )


def _build_race_payload(ledger_id: str, tag: str, round_idx: int) -> dict[str, Any]:
    if ledger_id == "verified_days":
        start = round_idx % 12
        end = start + 1 + (round_idx % 4)
        return {
            "date": _today_midnight_iso(),
            "notes": f"race:{tag}:r{round_idx}",
            "entries": [{"work_type": "dev", "start_hour": start, "end_hour": end}],
        }
    palette = ["#3b82f6", "#22c55e", "#f59e0b", "#a78bfa", "#ec4899"]
    return {
        "notes": f"race:{tag}:r{round_idx}",
        "value": {
            "label": f"Race-{tag}-r{round_idx}",
            "color": palette[round_idx % len(palette)],
        },
    }


def _race_headers(incoming: Request, default_actor: str) -> dict[str, str]:
    headers: dict[str, str] = {"Content-Type": "application/json"}
    auth_hdr = incoming.headers.get("authorization")
    principal_hdr = incoming.headers.get("x-ms-client-principal")
    if auth_hdr:
        headers["Authorization"] = auth_hdr
    if principal_hdr:
        headers["X-MS-CLIENT-PRINCIPAL"] = principal_hdr
    if not auth_hdr and not principal_hdr:
        headers["X-Actor"] = incoming.headers.get("x-actor") or default_actor
        headers["X-Roles"] = incoming.headers.get("x-roles") or "TimeTracker.Admin"
    return headers


def create_app(
    *,
    collections: dict[str, Any] | None = None,
    heads_collection: Any = None,
    cursors_collection: Any = None,
    state_client: Any = None,
    publisher: EventPublisher | None = None,
    signing_key_path: Path | None = None,
    replica_urls: list[str] | None = None,
    replica_clients: dict[str, httpx2.AsyncClient] | None = None,
) -> FastAPI:
    """Create the ledger-chaos FastAPI application."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        mongo_client: Any = None
        raw_ledgers = os.getenv("LEDGER_COLLECTIONS", "work_types,verified_days")
        ledger_names = [item.strip() for item in raw_ledgers.split(",") if item.strip()]
        if not ledger_names:
            ledger_names = ["work_types", "verified_days"]

        resolved_collections = dict(collections) if collections is not None else {}
        resolved_heads = heads_collection
        resolved_cursors = cursors_collection
        if collections is None:
            from pymongo import AsyncMongoClient

            mongo_uri = os.getenv("MONGO_URI", "mongodb://mongodb:27017/")
            mongo_db = os.getenv("MONGO_DB", "hello_dapr")
            mongo_client = AsyncMongoClient(mongo_uri)
            db = mongo_client[mongo_db]
            resolved_collections = {name: db[name] for name in ledger_names}
            if resolved_heads is None:
                resolved_heads = db["dapr_ledger_stream_heads"]
            if resolved_cursors is None:
                resolved_cursors = db["dapr_ledger_pub_cursors"]

        dapr_url = os.getenv("DAPR_HTTP_URL", "http://localhost:3500")
        pubsub_name = os.getenv("DAPR_PUBSUB_NAME", "pubsub")
        statestore_name = os.getenv("DAPR_STATESTORE_NAME", "statestore")
        ledger_topic = os.getenv("LEDGER_TOPIC", "ledger-entries")
        target_app_id = os.getenv("TARGET_APP_ID", "time-tracker")

        resolved_publisher = publisher or DaprEventPublisher(
            dapr_http_url=dapr_url,
            pubsub_name=pubsub_name,
        )
        resolved_state = state_client or DaprStateClient(
            dapr_http_url=dapr_url,
            store_name=statestore_name,
        )

        if replica_clients is not None:
            resolved_replicas = list(replica_clients.keys())
            owned_clients: dict[str, httpx2.AsyncClient] = {}
            active_clients = dict(replica_clients)
        else:
            raw_urls = os.getenv(
                "REPLICA_URLS", "http://time-tracker-1:8000,http://time-tracker-2:8000"
            )
            urls = replica_urls or [u.strip().rstrip("/") for u in raw_urls.split(",") if u.strip()]
            resolved_replicas = urls
            owned_clients = {
                url: httpx2.AsyncClient(base_url=url, timeout=10.0) for url in urls
            }
            active_clients = owned_clients

        vault_url = os.getenv("KEY_VAULT_URL", "").strip()
        signer_backend = os.getenv("SIGNER_BACKEND", "").strip().lower() or (
            "azure" if vault_url else "local"
        )
        if signer_backend not in ("azure", "local"):
            raise ValueError(f"Unsupported SIGNER_BACKEND: {signer_backend!r}")
        key_name = (
            os.getenv("KEY_VAULT_KEY_NAME", "time-tracker-signing").strip()
            or "time-tracker-signing"
        )

        app.state.mongo_client = mongo_client
        app.state.collections = resolved_collections
        app.state.heads_collection = resolved_heads
        app.state.cursors_collection = resolved_cursors
        app.state.target_app_id = target_app_id
        app.state.target_ledger_ids = list(resolved_collections.keys())
        app.state.ledger_topic = ledger_topic
        app.state.pubsub_name = pubsub_name
        app.state.state = resolved_state
        app.state.publisher = resolved_publisher
        app.state.signer_backend = signer_backend
        app.state.key_vault_url = vault_url
        app.state.key_vault_key_name = key_name
        app.state.signing_key_path = signing_key_path or Path(
            os.getenv("SIGNING_KEY_PATH", "/data/keys/time-tracker.pem")
        )
        app.state.cached_signer = None
        app.state.replica_names = resolved_replicas
        app.state.replica_clients = active_clients
        try:
            yield
        finally:
            if app.state.cached_signer is not None:
                close_signer = getattr(app.state.cached_signer, "close", None)
                if callable(close_signer):
                    res = close_signer()
                    if inspect.isawaitable(res):
                        await res
            for client in owned_clients.values():
                await client.aclose()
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
        description="Consumes dapr-ledger events via Dapr Pub/Sub, performs reversible tampering & checkpointer attacks, and coordinates multi-replica race tests.",
        version=dapr_ledger.__version__,
        lifespan=lifespan,
    )

    def _get_collection(request: Request, ledger_id: str) -> Any:
        col = request.app.state.collections.get(ledger_id)
        if col is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Unknown ledger_id {ledger_id!r}; expected one of {request.app.state.target_ledger_ids}",
            )
        return col

    def _get_compromised_signer(request: Request) -> Signer:
        cached = request.app.state.cached_signer
        if cached is not None:
            return cached
        if request.app.state.signer_backend == "azure":
            from dapr_ledger.azure import AzureKeyVaultSigner

            vault_url = request.app.state.key_vault_url
            key_name = request.app.state.key_vault_key_name
            if not vault_url:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="KEY_VAULT_URL is not configured for Azure Key Vault signer",
                )
            try:
                signer = AzureKeyVaultSigner(vault_url=vault_url, key_name=key_name)
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=f"Key Vault signer unavailable: {exc}",
                ) from exc
            request.app.state.cached_signer = signer
            return signer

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
    async def health(request: Request):
        return {
            "status": "ok",
            "service": "ledger-chaos",
            "target_app_id": request.app.state.target_app_id,
            "target_ledger_ids": request.app.state.target_ledger_ids,
            "replicas": request.app.state.replica_names,
            "dapr_ledger_version": dapr_ledger.__version__,
        }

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
        target_ledger_ids = set(request.app.state.target_ledger_ids)

        if event_type == "head_attestation":
            att = payload.get("attestation") if isinstance(payload.get("attestation"), dict) else {}
            if att.get("app_id") != target_app_id or att.get("ledger_id") not in target_ledger_ids:
                return {"status": "SUCCESS", "ignored": True}
            record = {
                "event_type": "head_attestation",
                "ledger_id": att.get("ledger_id"),
                "received_at": datetime.now(timezone.utc).isoformat(),
                "event_id": payload.get("event_id"),
                "attested_at": att.get("attested_at"),
                "heads": att.get("heads", []),
                "key_id": payload.get("key_id"),
            }
        else:
            entry = payload.get("entry") if isinstance(payload.get("entry"), dict) else {}
            if entry.get("app_id") != target_app_id or entry.get("ledger_id") not in target_ledger_ids:
                return {"status": "SUCCESS", "ignored": True}
            record = {
                "event_type": "ledger_entry_appended",
                "ledger_id": entry.get("ledger_id"),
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
        """Return all streams across configured ledgers from MongoDB, plus any active snapshots."""
        state: DaprStateClient = request.app.state.state
        snapshots: list[dict[str, Any]] = (await state.get(SNAPSHOTS_INDEX_KEY)) or []
        snap_by_key_ver = {
            (s.get("ledger_id", "work_types"), s["stream_key"], s["version"]): s
            for s in snapshots
        }

        out: list[dict[str, Any]] = []
        for ledger_id, col in request.app.state.collections.items():
            db_keys = await col.distinct("sk")
            snap_keys = {
                s["stream_key"]
                for s in snapshots
                if s.get("ledger_id", "work_types") == ledger_id
            }
            all_keys = sorted(set(db_keys) | snap_keys)
            for stream_key in all_keys:
                docs = await col.find({"sk": stream_key}, sort=[("v", 1)]).to_list(
                    length=None
                )
                seen_versions: set[int] = set()
                entries: list[dict[str, Any]] = []
                for doc in docs:
                    clean = stored_entry_to_dict(deserialize_stored_entry(doc))
                    ver = int(clean.get("version", 0))
                    seen_versions.add(ver)
                    snap_meta = snap_by_key_ver.get((ledger_id, stream_key, ver))
                    clean["has_snapshot"] = snap_meta is not None
                    clean["snapshot_kind"] = snap_meta.get("kind") if snap_meta else None
                    clean["deleted_from_db"] = False
                    entries.append(clean)

                for (lid, sk, ver), snap_meta in sorted(snap_by_key_ver.items()):
                    if lid == ledger_id and sk == stream_key and ver not in seen_versions:
                        entries.append(
                            {
                                "ledger_id": ledger_id,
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
                out.append(
                    {
                        "ledger_id": ledger_id,
                        "stream_key": stream_key,
                        "entries": entries,
                    }
                )
        return out

    async def _ensure_snapshot(
        request: Request, ledger_id: str, stream_key: str, version: int, *, kind: str = "mutated"
    ) -> dict[str, Any]:
        col = _get_collection(request, ledger_id)
        state: DaprStateClient = request.app.state.state

        doc = await col.find_one({"sk": stream_key, "v": version})
        if doc is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"LedgerEntry {ledger_id}/{stream_key!r} v{version} not found",
            )

        snap_key = _snapshot_key(ledger_id, stream_key, version)
        existing = await state.get(snap_key)
        if existing is None:
            clean_doc = dict(doc)
            clean_doc.pop("_id", None)
            await state.set(snap_key, {"kind": kind, "raw_json": json.dumps(clean_doc)})

            index: list[dict[str, Any]] = (await state.get(SNAPSHOTS_INDEX_KEY)) or []
            if not any(
                item.get("ledger_id", "work_types") == ledger_id
                and item["stream_key"] == stream_key
                and item["version"] == version
                for item in index
            ):
                index.append(
                    {
                        "ledger_id": ledger_id,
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
        col = _get_collection(request, req.ledger_id)
        raw_original = await _ensure_snapshot(
            request, req.ledger_id, req.stream_key, req.version, kind="mutated"
        )
        original = stored_entry_to_dict(deserialize_stored_entry(raw_original))
        new_payload = dict(original["payload"])
        if req.ledger_id == "verified_days":
            entries = [list(item) for item in new_payload.get("entries", [["dev", 1, 9, 17]])]
            if entries:
                entries[0][3] = req.tampered_end_hour if req.tampered_end_hour is not None else 23
            new_payload["entries"] = entries
        else:
            new_payload["label"] = (
                req.tampered_label
                or f"{new_payload.get('label', req.stream_key)} [HACKED]"
            )
            new_payload["color"] = req.tampered_color or "#ef4444"

        await col.update_one(
            {"sk": req.stream_key, "v": req.version},
            {"$set": {"p": new_payload, "n": req.tampered_notes}},
        )
        return {
            "action": "tamper-value",
            "ledger_id": req.ledger_id,
            "stream_key": req.stream_key,
            "version": req.version,
            "tampered_payload": new_payload,
            "tampered_notes": req.tampered_notes,
        }

    @app.post("/chaos/tamper-chain")
    async def tamper_chain(req: TamperChainRequest, request: Request):
        col = _get_collection(request, req.ledger_id)
        await _ensure_snapshot(
            request, req.ledger_id, req.stream_key, req.version, kind="mutated"
        )
        corrupted_prev = "corrupted-prev-hash-deadbeef"
        await col.update_one(
            {"sk": req.stream_key, "v": req.version},
            {"$set": {"ph": corrupted_prev}},
        )
        return {
            "action": "tamper-chain",
            "ledger_id": req.ledger_id,
            "stream_key": req.stream_key,
            "version": req.version,
            "corrupted_prev_hash": corrupted_prev,
        }

    @app.post("/chaos/rollback")
    async def rollback_stream(req: RollbackRequest, request: Request):
        col = _get_collection(request, req.ledger_id)
        docs = await col.find(
            {"sk": req.stream_key}, sort=[("v", -1)], limit=req.count
        ).to_list(length=req.count)
        if not docs:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No entries found for stream {req.ledger_id}/{req.stream_key!r}",
            )

        deleted_versions: list[int] = []
        newest_ts: str | None = None
        for doc in docs:
            ver = int(doc["v"])
            if newest_ts is None:
                newest_ts = str(doc.get("ts", ""))
            await _ensure_snapshot(request, req.ledger_id, req.stream_key, ver, kind="deleted")
            await col.delete_one({"sk": req.stream_key, "v": ver})
            deleted_versions.append(ver)

        deleted_versions.sort()
        return {
            "action": "rollback",
            "ledger_id": req.ledger_id,
            "stream_key": req.stream_key,
            "deleted_versions": deleted_versions,
            "newest_deleted_timestamp": newest_ts,
            "expected_checkpointer_effect": "Trigger /attest (after ATTESTATION_CLOCK_SKEW_SECONDS) so checkpointer detects rollback_detected and HALTS stream.",
        }

    @app.post("/chaos/revert")
    async def revert_entry(req: RevertRequest, request: Request):
        col = _get_collection(request, req.ledger_id)
        state: DaprStateClient = request.app.state.state
        snap_key = _snapshot_key(req.ledger_id, req.stream_key, req.version)
        snap_payload = await state.get(snap_key)
        if snap_payload is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No TamperSnapshot found for {req.ledger_id}/{req.stream_key!r} v{req.version}",
            )
        kind = snap_payload.get("kind", "mutated") if isinstance(snap_payload, dict) else "mutated"
        original = (
            json.loads(snap_payload["raw_json"])
            if isinstance(snap_payload, dict) and "raw_json" in snap_payload
            else snap_payload
        )

        if kind == "deleted":
            existing_doc = await col.find_one({"sk": req.stream_key, "v": req.version})
            if existing_doc is None:
                await col.insert_one(original)
            else:
                await col.replace_one({"sk": req.stream_key, "v": req.version}, original)
        else:
            await col.replace_one(
                {"sk": req.stream_key, "v": req.version},
                original,
            )
        await state.delete(snap_key)

        index: list[dict[str, Any]] = (await state.get(SNAPSHOTS_INDEX_KEY)) or []
        index = [
            item
            for item in index
            if not (
                item.get("ledger_id", "work_types") == req.ledger_id
                and item["stream_key"] == req.stream_key
                and item["version"] == req.version
            )
        ]
        await state.set(SNAPSHOTS_INDEX_KEY, index)

        return {
            "action": "revert",
            "ledger_id": req.ledger_id,
            "stream_key": req.stream_key,
            "version": req.version,
            "kind": kind,
            "restored": True,
        }

    async def _latest_doc(request: Request, ledger_id: str, stream_key: str) -> dict[str, Any] | None:
        col = _get_collection(request, ledger_id)
        doc = await col.find_one({"sk": stream_key}, sort=[("v", -1)])
        if doc is None:
            return None
        return stored_entry_to_dict(deserialize_stored_entry(doc))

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
            "ledger_id": event.entry.ledger_id,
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
        latest = await _latest_doc(request, req.ledger_id, req.stream_key)
        event = await build_bad_signature_event(
            app_id=request.app.state.target_app_id,
            ledger_id=req.ledger_id,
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
        latest = await _latest_doc(request, req.ledger_id, req.stream_key)
        event = await build_untrusted_key_event(
            app_id=request.app.state.target_app_id,
            ledger_id=req.ledger_id,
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
        latest = await _latest_doc(request, req.ledger_id, req.stream_key)
        event = await build_spoof_app_event(
            spoofed_app_id=req.spoofed_app_id,
            ledger_id=req.ledger_id,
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
        latest = await _latest_doc(request, req.ledger_id, req.stream_key)
        event = await build_version_gap_event(
            app_id=request.app.state.target_app_id,
            ledger_id=req.ledger_id,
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
        latest = await _latest_doc(request, req.ledger_id, req.stream_key)
        if latest is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Stream {req.ledger_id}/{req.stream_key!r} must have at least 1 entry before forking",
            )
        signer = _get_compromised_signer(request)
        event = await build_fork_event(
            app_id=request.app.state.target_app_id,
            ledger_id=req.ledger_id,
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
        latest = await _latest_doc(request, req.ledger_id, req.stream_key)
        if latest is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Stream {req.ledger_id}/{req.stream_key!r} must have at least 1 entry before bad-prev-hash attack",
            )
        signer = _get_compromised_signer(request)
        event = await build_bad_prev_hash_event(
            app_id=request.app.state.target_app_id,
            ledger_id=req.ledger_id,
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

    @app.post("/chaos/race")
    async def coordinate_replica_race(req: RaceConditionRequest, request: Request):
        clients: dict[str, httpx2.AsyncClient] = request.app.state.replica_clients
        if len(clients) < 2:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="At least 2 time-tracker replicas are required for race coordination",
            )
        col = _get_collection(request, req.ledger_id)
        headers = _race_headers(request, req.actor)
        path_prefix = "/work-types" if req.ledger_id == "work_types" else "/days"
        target_path = f"{path_prefix}/{req.stream_key}"
        verify_path = f"{path_prefix}/{req.stream_key}/verify"

        for name, client in clients.items():
            try:
                h_resp = await client.get("/health")
                h_resp.raise_for_status()
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail=f"Replica {name} unhealthy: {exc}",
                ) from exc

        if req.ledger_id == "verified_days":
            first_client = next(iter(clients.values()))
            wt_check = await first_client.get("/work-types/dev", headers=headers)
            if wt_check.status_code == 404:
                seed_wt = await first_client.post(
                    "/work-types/dev",
                    headers=headers,
                    json={
                        "notes": "race-seed worktype",
                        "value": {"label": "Development", "color": "#3b82f6"},
                    },
                )
                if seed_wt.status_code not in (201, 409):
                    raise HTTPException(
                        status_code=status.HTTP_502_BAD_GATEWAY,
                        detail=f"Failed seeding 'dev' worktype: {seed_wt.text}",
                    )

        async def _send_append(
            client: httpx2.AsyncClient,
            replica_name: str,
            round_idx: int,
            worker_tag: str,
        ) -> dict[str, Any]:
            t0 = time.monotonic()
            resp = await client.post(
                target_path,
                headers=headers,
                json=_build_race_payload(req.ledger_id, worker_tag, round_idx),
            )
            latency_ms = round((time.monotonic() - t0) * 1000, 2)
            body_json: Any = None
            try:
                body_json = resp.json()
            except Exception:
                body_json = resp.text
            inst_id = resp.headers.get("x-instance-id") or (
                body_json.get("detail", {}).get("instance_id")
                if isinstance(body_json, dict) and isinstance(body_json.get("detail"), dict)
                else replica_name
            )
            return {
                "round": round_idx,
                "replica": replica_name,
                "instance_id": inst_id,
                "status_code": resp.status_code,
                "version": body_json.get("version")
                if resp.status_code == 201 and isinstance(body_json, dict)
                else None,
                "entry_hash": body_json.get("entry_hash")
                if resp.status_code == 201 and isinstance(body_json, dict)
                else None,
                "conflict": resp.status_code == 409,
                "latency_ms": latency_ms,
                "detail": body_json.get("detail")
                if resp.status_code != 201 and isinstance(body_json, dict)
                else None,
            }

        attempts: list[dict[str, Any]] = []
        replica_items = list(clients.items())

        if req.mode == "simultaneous_conflict":
            total_workers = len(replica_items) * req.concurrency_per_replica
            for round_idx in range(1, req.rounds + 1):
                barrier = asyncio.Barrier(total_workers)

                async def _round_worker(
                    r_name: str, r_client: httpx2.AsyncClient, slot: int, r_idx: int = round_idx
                ) -> dict[str, Any]:
                    await barrier.wait()
                    return await _send_append(r_client, r_name, r_idx, f"{r_name}-w{slot}")

                tasks = [
                    _round_worker(r_name, r_client, slot)
                    for r_name, r_client in replica_items
                    for slot in range(req.concurrency_per_replica)
                ]
                attempts.extend(await asyncio.gather(*tasks))
        else:
            total_workers = len(replica_items) * req.concurrency_per_replica
            barrier = asyncio.Barrier(total_workers)
            max_attempts_per_worker = req.total_writes_per_replica * 15

            async def _storm_worker(
                r_name: str, r_client: httpx2.AsyncClient, slot: int
            ) -> list[dict[str, Any]]:
                await barrier.wait()
                worker_log: list[dict[str, Any]] = []
                wins = 0
                seq = 0
                while wins < req.total_writes_per_replica and seq < max_attempts_per_worker:
                    seq += 1
                    res = await _send_append(r_client, r_name, seq, f"{r_name}-s{slot}")
                    worker_log.append(res)
                    if res["status_code"] == 201:
                        wins += 1
                    elif res["status_code"] != 409:
                        break
                return worker_log

            results_nested = await asyncio.gather(
                *[
                    _storm_worker(r_name, r_client, slot)
                    for r_name, r_client in replica_items
                    for slot in range(req.concurrency_per_replica)
                ]
            )
            for chunk in results_nested:
                attempts.extend(chunk)

        replica_verifications: list[dict[str, Any]] = []
        for r_name, r_client in replica_items:
            v_resp = await r_client.get(verify_path, headers=headers)
            if v_resp.status_code == 200:
                verified_list = v_resp.json()
                all_valid = all(item.get("status") == "valid" for item in verified_list)
                versions = [item["entry"]["version"] for item in verified_list]
                replica_verifications.append(
                    {
                        "replica": r_name,
                        "instance_id": v_resp.headers.get("x-instance-id", r_name),
                        "status_code": 200,
                        "all_valid": all_valid,
                        "entry_count": len(verified_list),
                        "latest_version": versions[-1] if versions else 0,
                        "latest_hash": verified_list[-1]["entry"]["entry_hash"]
                        if verified_list
                        else None,
                    }
                )
            else:
                replica_verifications.append(
                    {
                        "replica": r_name,
                        "instance_id": v_resp.headers.get("x-instance-id", r_name),
                        "status_code": v_resp.status_code,
                        "all_valid": False,
                        "entry_count": 0,
                        "latest_version": 0,
                        "latest_hash": None,
                    }
                )

        db_docs = await col.find({"sk": req.stream_key}, sort=[("v", 1)]).to_list(
            length=None
        )
        db_versions = [int(doc["v"]) for doc in db_docs]
        versions_contiguous = db_versions == list(range(1, len(db_versions) + 1))

        outbox_remaining: int | None = None
        if (
            request.app.state.heads_collection is not None
            and request.app.state.cursors_collection is not None
        ):
            key_filter = {"ledger_id": req.ledger_id, "stream_key": req.stream_key}
            head_doc = await request.app.state.heads_collection.find_one(key_filter)
            if head_doc is None:
                outbox_remaining = 0
            else:
                head_ver = int(head_doc.get("head_version", 0))
                cur_doc = await request.app.state.cursors_collection.find_one(key_filter)
                pub_cursor = PublishCursor.from_raw(cur_doc)
                outbox_remaining = sum(
                    1
                    for v in range(pub_cursor.published_through + 1, head_ver + 1)
                    if v not in pub_cursor.extra
                )

        wins_by_instance: dict[str, int] = {}
        conflicts_by_instance: dict[str, int] = {}
        other_errors = 0
        for att in attempts:
            inst = str(att["instance_id"])
            if att["status_code"] == 201:
                wins_by_instance[inst] = wins_by_instance.get(inst, 0) + 1
            elif att["status_code"] == 409:
                conflicts_by_instance[inst] = conflicts_by_instance.get(inst, 0) + 1
            else:
                other_errors += 1

        all_replicas_valid = all(v["all_valid"] for v in replica_verifications)
        latest_hashes = {v["latest_hash"] for v in replica_verifications}

        return {
            "mode": req.mode,
            "ledger_id": req.ledger_id,
            "stream_key": req.stream_key,
            "replicas": [v["instance_id"] for v in replica_verifications],
            "summary": {
                "total_attempts": len(attempts),
                "total_wins_201": sum(wins_by_instance.values()),
                "total_conflicts_409": sum(conflicts_by_instance.values()),
                "other_errors": other_errors,
                "wins_by_instance": wins_by_instance,
                "conflicts_by_instance": conflicts_by_instance,
                "db_entry_count": len(db_docs),
                "versions_contiguous": versions_contiguous,
                "all_replicas_valid": all_replicas_valid,
                "replicas_agree_on_head": len(latest_hashes) == 1,
                "outbox_remaining": outbox_remaining,
            },
            "replica_verifications": replica_verifications,
            "attempts": attempts,
        }

    return app


app = create_app()
