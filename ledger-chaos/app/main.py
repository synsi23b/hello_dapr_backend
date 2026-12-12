from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request, status
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel

EVENTS_STATE_KEY = "chaos:events:recent"
SNAPSHOTS_INDEX_KEY = "chaos:snapshots:index"


def _snapshot_key(key: str, version: int) -> str:
    return f"chaos:snapshot:{key}:{version}"


class TamperValueRequest(BaseModel):
    key: str
    version: int
    tampered_notes: str = "ILLEGALLY_MODIFIED_BY_CHAOS"
    tampered_rate_limit_rps: float | None = None
    tampered_maintenance_mode: bool | None = None


class TamperChainRequest(BaseModel):
    key: str
    version: int


class RevertRequest(BaseModel):
    key: str
    version: int


class DaprStateClient:
    def __init__(self, dapr_http_url: str, store_name: str = "statestore") -> None:
        self.base_url = f"{dapr_http_url.rstrip('/')}/v1.0/state/{store_name}"

    async def get(self, key: str) -> Any | None:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{self.base_url}/{key}")
            if resp.status_code == 204 or not resp.content:
                return None
            resp.raise_for_status()
            return resp.json()

    async def set(self, key: str, value: Any) -> None:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(self.base_url, json=[{"key": key, "value": value}])
            resp.raise_for_status()

    async def delete(self, key: str) -> None:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.delete(f"{self.base_url}/{key}")
            resp.raise_for_status()


@asynccontextmanager
async def lifespan(app: FastAPI):
    mongo_uri = os.getenv("MONGO_URI", "mongodb://mongodb:27017/?replicaSet=rs0")
    mongo_db = os.getenv("MONGO_DB", "hello_dapr")
    collection_name = os.getenv("LEDGER_COLLECTION", "app_config_ledger")
    target_app_id = os.getenv("TARGET_APP_ID", "config-ledger")
    ledger_topic = os.getenv("LEDGER_TOPIC", "ledger-entries")
    dapr_url = os.getenv("DAPR_HTTP_URL", "http://localhost:3500")
    pubsub_name = os.getenv("DAPR_PUBSUB_NAME", "pubsub")
    statestore_name = os.getenv("DAPR_STATESTORE_NAME", "statestore")

    client = AsyncIOMotorClient(mongo_uri)
    db = client[mongo_db]

    app.state.mongo_client = client
    app.state.collection = db[collection_name]
    app.state.target_app_id = target_app_id
    app.state.target_ledger_id = collection_name
    app.state.ledger_topic = ledger_topic
    app.state.pubsub_name = pubsub_name
    app.state.state = DaprStateClient(dapr_http_url=dapr_url, store_name=statestore_name)
    yield
    client.close()


app = FastAPI(
    title="ledger-chaos",
    description="Consumes LedgerEntryAppended events via Dapr Pub/Sub and performs reversible ledger tampering.",
    version="0.1.0",
    lifespan=lifespan,
)


@app.get("/health")
async def health():
    return {"status": "ok", "service": "ledger-chaos"}


@app.get("/dapr/subscribe")
async def dapr_subscribe():
    match_expr = (
        f'event.data.entry.app_id == "{app.state.target_app_id}" '
        f'&& event.data.entry.ledger_id == "{app.state.target_ledger_id}"'
    )
    return [
        {
            "pubsubname": app.state.pubsub_name,
            "topic": app.state.ledger_topic,
            "routes": {
                "rules": [
                    {"match": match_expr, "path": "/events/ledger-entries"},
                ],
                "default": "/events/ignored",
            },
        }
    ]


@app.post("/events/ignored")
async def on_ignored_event():
    return {"status": "SUCCESS", "ignored": True}


@app.post("/events/ledger-entries")
async def on_ledger_entry(request: Request):
    body = await request.json()
    payload = body.get("data", body) if isinstance(body, dict) else body
    if not isinstance(payload, dict):
        return {"status": "DROP"}

    entry = payload.get("entry") if isinstance(payload.get("entry"), dict) else {}
    if (
        entry.get("app_id") != app.state.target_app_id
        or entry.get("ledger_id") != app.state.target_ledger_id
    ):
        return {"status": "SUCCESS", "ignored": True}

    event_id = payload.get("event_id")
    state: DaprStateClient = app.state.state
    events: list[dict[str, Any]] = (await state.get(EVENTS_STATE_KEY)) or []

    if event_id and any(e.get("event_id") == event_id for e in events):
        return {"status": "SUCCESS", "duplicate": True}

    record = {
        "received_at": datetime.now(timezone.utc).isoformat(),
        "key": entry.get("stream_key"),
        "version": entry.get("version"),
        "actor": entry.get("actor"),
        "notes": entry.get("notes"),
        "entry_hash": payload.get("entry_hash"),
        **payload,
    }
    events.insert(0, record)
    events = events[:50]
    await state.set(EVENTS_STATE_KEY, events)
    return {"status": "SUCCESS"}


@app.get("/events")
async def list_events():
    state: DaprStateClient = app.state.state
    return (await state.get(EVENTS_STATE_KEY)) or []


@app.get("/snapshots")
async def list_snapshots():
    state: DaprStateClient = app.state.state
    return (await state.get(SNAPSHOTS_INDEX_KEY)) or []


@app.get("/ledger")
async def list_ledger_history():
    """Return all config keys and their full versioned LedgerEntry history from MongoDB."""
    col = app.state.collection
    state: DaprStateClient = app.state.state
    snapshots = (await state.get(SNAPSHOTS_INDEX_KEY)) or []
    tampered_set = {(s["key"], s["version"]) for s in snapshots}

    keys = sorted(await col.distinct("key"))
    out: list[dict[str, Any]] = []
    for key in keys:
        docs = await col.find({"key": key}, sort=[("version", 1)]).to_list(length=None)
        entries: list[dict[str, Any]] = []
        for doc in docs:
            clean = dict(doc)
            clean.pop("_id", None)
            clean["has_snapshot"] = (key, clean.get("version")) in tampered_set
            entries.append(clean)
        out.append({"key": key, "entries": entries})
    return out


async def _ensure_snapshot(key: str, version: int) -> dict[str, Any]:
    col = app.state.collection
    state: DaprStateClient = app.state.state

    doc = await col.find_one({"key": key, "version": version})
    if doc is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"LedgerEntry {key!r} v{version} not found",
        )

    snap_key = _snapshot_key(key, version)
    existing = await state.get(snap_key)
    if existing is None:
        clean_doc = dict(doc)
        clean_doc.pop("_id", None)
        await state.set(snap_key, {"raw_json": json.dumps(clean_doc)})

        index: list[dict[str, Any]] = (await state.get(SNAPSHOTS_INDEX_KEY)) or []
        if not any(item["key"] == key and item["version"] == version for item in index):
            index.append(
                {
                    "key": key,
                    "version": version,
                    "snapshotted_at": datetime.now(timezone.utc).isoformat(),
                }
            )
            await state.set(SNAPSHOTS_INDEX_KEY, index)
        return clean_doc
    return json.loads(existing["raw_json"]) if isinstance(existing, dict) and "raw_json" in existing else existing


@app.post("/chaos/tamper-value")
async def tamper_value(req: TamperValueRequest):
    original = await _ensure_snapshot(req.key, req.version)
    new_value = dict(original["value"])
    if req.tampered_rate_limit_rps is not None:
        new_value["rate_limit_rps"] = req.tampered_rate_limit_rps
    new_value["maintenance_mode"] = (
        req.tampered_maintenance_mode if req.tampered_maintenance_mode is not None else True
    )

    await app.state.collection.update_one(
        {"key": req.key, "version": req.version},
        {"$set": {"value": new_value, "notes": req.tampered_notes}},
    )
    return {
        "action": "tamper-value",
        "key": req.key,
        "version": req.version,
        "tampered_value": new_value,
        "tampered_notes": req.tampered_notes,
    }


@app.post("/chaos/tamper-chain")
async def tamper_chain(req: TamperChainRequest):
    await _ensure_snapshot(req.key, req.version)
    corrupted_prev = "corrupted-prev-hash-deadbeef"
    await app.state.collection.update_one(
        {"key": req.key, "version": req.version},
        {"$set": {"prev_hash": corrupted_prev}},
    )
    return {
        "action": "tamper-chain",
        "key": req.key,
        "version": req.version,
        "corrupted_prev_hash": corrupted_prev,
    }


@app.post("/chaos/revert")
async def revert_entry(req: RevertRequest):
    state: DaprStateClient = app.state.state
    snap_key = _snapshot_key(req.key, req.version)
    snap_payload = await state.get(snap_key)
    if snap_payload is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No TamperSnapshot found for {req.key!r} v{req.version}",
        )
    original = (
        json.loads(snap_payload["raw_json"])
        if isinstance(snap_payload, dict) and "raw_json" in snap_payload
        else snap_payload
    )

    await app.state.collection.replace_one(
        {"key": req.key, "version": req.version},
        original,
    )
    await state.delete(snap_key)

    index: list[dict[str, Any]] = (await state.get(SNAPSHOTS_INDEX_KEY)) or []
    index = [item for item in index if not (item["key"] == req.key and item["version"] == req.version)]
    await state.set(SNAPSHOTS_INDEX_KEY, index)

    return {"action": "revert", "key": req.key, "version": req.version, "restored": True}
