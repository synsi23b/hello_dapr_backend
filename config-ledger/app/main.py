from __future__ import annotations

import asyncio
import contextlib
import os
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, status
from motor.motor_asyncio import AsyncIOMotorClient
from pydantic import BaseModel, Field

from app.auth import AuthenticatedActor, Authenticator, get_current_actor
from app.ledger import ConcurrentWriteError, DaprEventPublisher, TypedLedger
from app.models import AppConfig, ConfigSummary, LedgerEntry, VerifiedLedgerEntry
from app.signing import create_signer


class WriteConfigRequest(BaseModel):
    value: AppConfig
    notes: str = Field(..., min_length=1, max_length=500)

async def _publish_retry_loop(ledger: TypedLedger[AppConfig], interval_seconds: float) -> None:
    while True:
        await asyncio.sleep(interval_seconds)
        with contextlib.suppress(Exception):
            await ledger.retry_unpublished()



@asynccontextmanager
async def lifespan(app: FastAPI):
    mongo_uri = os.getenv("MONGO_URI", "mongodb://mongodb:27017/?replicaSet=rs0")
    mongo_db = os.getenv("MONGO_DB", "hello_dapr")
    dapr_url = os.getenv("DAPR_HTTP_URL", "http://localhost:3500")
    pubsub_name = os.getenv("DAPR_PUBSUB_NAME", "pubsub")
    app_id = os.getenv("APP_ID", "config-ledger")
    ledger_topic = os.getenv("LEDGER_TOPIC", "ledger-entries")
    ledger_module_version = os.getenv("LEDGER_MODULE_VERSION", "0.2.0")
    retry_interval = float(os.getenv("PUBLISH_RETRY_INTERVAL_SECONDS", "60"))

    client = AsyncIOMotorClient(mongo_uri)
    db = client[mongo_db]
    signer = create_signer()
    publisher = DaprEventPublisher(dapr_http_url=dapr_url, pubsub_name=pubsub_name)

    ledger = TypedLedger(
        collection=db["app_config_ledger"],
        config_model=AppConfig,
        signer=signer,
        publisher=publisher,
        collection_name="app_config_ledger",
        app_id=app_id,
        ledger_module_version=ledger_module_version,
        topic_name=ledger_topic,
    )
    await ledger.ensure_indexes()
    authenticator = Authenticator.from_env()

    retry_task = asyncio.create_task(_publish_retry_loop(ledger, retry_interval))

    app.state.mongo_client = client
    app.state.ledger = ledger
    app.state.authenticator = authenticator
    app.state.signer = signer
    try:
        yield
    finally:
        retry_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await retry_task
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
async def list_configs(_actor: AuthenticatedActor = Depends(get_current_actor)):
    return await _get_ledger().list_configs()


@app.get("/configs/verify", response_model=list[ConfigSummary[AppConfig]])
async def verify_all_configs(_actor: AuthenticatedActor = Depends(get_current_actor)):
    return await _get_ledger().verify_all()


@app.get("/configs/{key}")
async def get_latest_config(key: str, _actor: AuthenticatedActor = Depends(get_current_actor)):
    latest = await _get_ledger().get_latest(key)
    if latest is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Config key {key!r} not found")
    return latest


@app.get("/configs/{key}/history")
async def get_config_history(key: str, _actor: AuthenticatedActor = Depends(get_current_actor)):
    history = await _get_ledger().get_history(key)
    if not history:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Config key {key!r} not found")
    return history


@app.get("/configs/{key}/verify", response_model=list[VerifiedLedgerEntry[AppConfig]])
async def verify_config_key(key: str, _actor: AuthenticatedActor = Depends(get_current_actor)):
    verified = await _get_ledger().verify_key(key)
    if not verified:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Config key {key!r} not found")
    return verified


@app.post("/configs/{key}", response_model=LedgerEntry[AppConfig], status_code=status.HTTP_201_CREATED)
async def append_config(
    key: str,
    body: WriteConfigRequest,
    auth: AuthenticatedActor = Depends(get_current_actor),
):
    try:
        return await _get_ledger().append(key=key, value=body.value, actor=auth.actor, notes=body.notes)
    except ConcurrentWriteError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
