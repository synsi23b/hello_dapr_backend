from __future__ import annotations

import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, status
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, Field

from app.auth import get_current_actor, get_verifier
from app.ledger import ConcurrentWriteError, DaprEventPublisher, LedgerFactory, TypedLedger
from app.models import AppConfig, ConfigSummary, LedgerEntry
from app.signing import create_signer


class WriteConfigRequest(BaseModel):
    value: AppConfig
    notes: str = Field(..., min_length=1, max_length=500)


@asynccontextmanager
async def lifespan(app: FastAPI):
    mongo_uri = os.getenv("MONGO_URI", "mongodb://mongodb:27017/?replicaSet=rs0")
    mongo_db = os.getenv("MONGO_DB", "hello_dapr")
    dapr_url = os.getenv("DAPR_HTTP_URL", "http://localhost:3500")
    pubsub_name = os.getenv("DAPR_PUBSUB_NAME", "pubsub")

    client = AsyncIOMotorClient(mongo_uri)
    db = client[mongo_db]
    signer = create_signer()
    publisher = DaprEventPublisher(dapr_http_url=dapr_url, pubsub_name=pubsub_name)

    ledger = LedgerFactory.create(
        db=db,
        signer=signer,
        publisher=publisher,
        collection_name="app_config_ledger",
        config_model=AppConfig,
        topic_name="config-changed",
    )
    await ledger.ensure_indexes()
    get_verifier()

    app.state.mongo_client = client
    app.state.ledger = ledger
    app.state.signer = signer
    yield
    client.close()


app = FastAPI(
    title="config-ledger",
    description="Append-only, hash-chained, cryptographically signed configuration ledger.",
    version="0.1.0",
    lifespan=lifespan,
)


def _get_ledger() -> TypedLedger[AppConfig]:
    return app.state.ledger


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "service": "config-ledger",
        "key_id": app.state.signer.key_id,
        "algorithm": app.state.signer.algorithm,
    }


@app.get("/configs", response_model=list[ConfigSummary[AppConfig]])
async def list_configs(_actor: str = Depends(get_current_actor)):
    return await _get_ledger().list_configs()


@app.get("/configs/{key}/history")
async def get_config_history(key: str, _actor: str = Depends(get_current_actor)):
    history = await _get_ledger().get_history(key)
    if not history:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Config key {key!r} not found")
    return history


@app.post("/configs/{key}", response_model=LedgerEntry[AppConfig], status_code=status.HTTP_201_CREATED)
async def append_config(
    key: str,
    body: WriteConfigRequest,
    actor: str = Depends(get_current_actor),
):
    try:
        return await _get_ledger().append(key=key, value=body.value, actor=actor, notes=body.notes)
    except ConcurrentWriteError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed to append/publish config: {exc}",
        ) from exc
