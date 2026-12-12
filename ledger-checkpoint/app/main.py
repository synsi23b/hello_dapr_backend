from __future__ import annotations

import asyncio
import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request, status

from app.auth import AuthenticatedActor, Authenticator, get_current_actor
from app.keys import AllowlistPolicy, create_key_resolver
from app.models import CheckpointRecord, MetricsSummary, SecurityIncident, StreamCursor
from app.processor import CheckpointProcessor
from app.storage import AzureBlobCheckpointStorage


@asynccontextmanager
async def lifespan(app: FastAPI):
    pubsub_name = os.getenv("DAPR_PUBSUB_NAME", "pubsub")
    ledger_topic = os.getenv("LEDGER_TOPIC", "ledger-entries")
    conn_str = os.getenv("AZURE_STORAGE_CONNECTION_STRING", "").strip() or None
    account_url = os.getenv("AZURE_STORAGE_ACCOUNT_URL", "").strip() or None
    checkpoints_container = os.getenv("CHECKPOINTS_CONTAINER", "checkpoints")
    state_container = os.getenv("RECEIVER_STATE_CONTAINER", "receiver-state")

    storage = AzureBlobCheckpointStorage(
        connection_string=conn_str,
        account_url=account_url,
        checkpoints_container=checkpoints_container,
        state_container=state_container,
    )
    for attempt in range(15):
        try:
            await storage.ensure_containers()
            break
        except Exception:
            if attempt == 14:
                raise
            await asyncio.sleep(1.0)

    key_resolver = create_key_resolver()
    policy = AllowlistPolicy.from_env()
    processor = CheckpointProcessor(
        storage=storage,
        key_resolver=key_resolver,
        policy=policy,
    )
    authenticator = Authenticator.from_env()

    app.state.pubsub_name = pubsub_name
    app.state.ledger_topic = ledger_topic
    app.state.storage = storage
    app.state.processor = processor
    app.state.authenticator = authenticator
    try:
        yield
    finally:
        await storage.close()


app = FastAPI(
    title="ledger-checkpoint",
    description="Independent WORM Checkpoint Receiver verifying LedgerEntryAppended events.",
    version="0.1.0",
    lifespan=lifespan,
)


@app.get("/health")
async def health():
    return {"status": "ok", "service": "ledger-checkpoint"}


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
    processor: CheckpointProcessor = request.app.state.processor
    result = await processor.process_raw_event(payload)
    return {"status": result.action}


@app.get("/metrics", response_model=MetricsSummary)
async def get_metrics(
    request: Request,
    _actor: AuthenticatedActor = Depends(get_current_actor),
):
    processor: CheckpointProcessor = request.app.state.processor
    return await processor.get_metrics()


@app.get("/checkpoints/{app_id}/{ledger_id}/{stream_key}", response_model=StreamCursor)
async def get_stream_cursor(
    app_id: str,
    ledger_id: str,
    stream_key: str,
    request: Request,
    _actor: AuthenticatedActor = Depends(get_current_actor),
):
    cursor, _ = await request.app.state.storage.get_cursor(app_id, ledger_id, stream_key)
    if cursor is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Stream cursor {app_id}/{ledger_id}/{stream_key} not found",
        )
    return cursor


@app.get(
    "/checkpoints/{app_id}/{ledger_id}/{stream_key}/{version}",
    response_model=CheckpointRecord,
)
async def get_checkpoint_version(
    app_id: str,
    ledger_id: str,
    stream_key: str,
    version: int,
    request: Request,
    _actor: AuthenticatedActor = Depends(get_current_actor),
):
    record = await request.app.state.storage.get_checkpoint(
        app_id, ledger_id, stream_key, version
    )
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Checkpoint {app_id}/{ledger_id}/{stream_key} v{version} not found",
        )
    return record


@app.get("/incidents", response_model=list[SecurityIncident])
async def list_incidents(
    request: Request,
    limit: int = 100,
    _actor: AuthenticatedActor = Depends(get_current_actor),
):
    return await request.app.state.storage.list_incidents(limit=limit)
