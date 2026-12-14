from __future__ import annotations

import contextlib
import inspect
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import dapr_ledger
from dapr_ledger import (
    ConcurrentWriteError,
    Ledger,
    LedgerRollbackError,
    LedgerRuntime,
    LedgerTamperedError,
    LocalPemKeyResolver,
    LocalSigner,
)
from dapr_ledger.models import LedgerEntry, StreamSummary, VerifiedLedgerEntry
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.publisher import EventPublisher
from dapr_ledger.reference.auth import AuthenticatedActor, Authenticator, get_current_actor
from dapr_ledger.signing import KeyResolver, Signer
from dapr_ledger.storage import LedgerStorage
from fastapi import Depends, FastAPI, HTTPException, Request, status

from app.models import AppConfig, AttestResponse, WriteConfigRequest

logger = logging.getLogger(__name__)


def _optional_float(env_name: str, default: float) -> float | None:
    raw = os.getenv(env_name, "").strip()
    if not raw:
        return default
    if raw.lower() in ("none", "off", "disabled"):
        return None
    return float(raw)


def create_app(
    *,
    storage: LedgerStorage | None = None,
    signer: Signer | None = None,
    key_resolver: KeyResolver | None = None,
    publisher: EventPublisher | None = None,
    authenticator: Authenticator | None = None,
    app_id: str | None = None,
    ledger_id: str | None = None,
    background_worker: bool = True,
) -> FastAPI:
    """Create the config-ledger FastAPI application backed by dapr-ledger."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        resolved_app_id = app_id or os.getenv("APP_ID", "config-ledger")
        resolved_ledger_id = ledger_id or os.getenv("LEDGER_ID", "app_config_ledger")
        mongo_client: Any = None
        resolved_storage = storage
        if resolved_storage is None:
            from pymongo import AsyncMongoClient

            mongo_uri = os.getenv("MONGO_URI", "mongodb://mongodb:27017/")
            mongo_db = os.getenv("MONGO_DB", "hello_dapr")
            mongo_client = AsyncMongoClient(mongo_uri)
            resolved_storage = MongoLedgerStorage(mongo_client[mongo_db])

        resolved_signer = signer
        if resolved_signer is None:
            key_path = Path(os.getenv("LOCAL_SIGNING_KEY_PATH", "/data/keys/config-ledger.pem"))
            pub_path = Path(
                os.getenv("LOCAL_PUBLIC_KEY_PATH", "/data/public-keys/config-ledger.pub.pem")
            )
            resolved_signer = LocalSigner(key_path, public_key_export_path=pub_path)

        resolved_key_resolver = key_resolver
        if resolved_key_resolver is None:
            pub_path = Path(
                os.getenv("LOCAL_PUBLIC_KEY_PATH", "/data/public-keys/config-ledger.pub.pem")
            )
            key_dir = pub_path.parent if pub_path.is_file() or not pub_path.exists() else pub_path
            resolved_key_resolver = LocalPemKeyResolver(
                key_path=key_dir,
                reload_interval_seconds=2.0,
            )

        dapr_url = os.getenv("DAPR_HTTP_URL", "http://localhost:3500")
        pubsub_name = os.getenv("DAPR_PUBSUB_NAME", "pubsub")
        ledger_topic = os.getenv("LEDGER_TOPIC", "ledger-entries")
        outbox_interval = _optional_float("OUTBOX_RETRY_INTERVAL_SECONDS", 5.0)
        attest_interval = _optional_float("ATTEST_INTERVAL_SECONDS", 15.0)

        runtime = LedgerRuntime()
        runtime.configure(
            app_id=resolved_app_id,
            storage=resolved_storage,
            signer=resolved_signer,
            key_resolver=resolved_key_resolver,
            publisher=publisher,
            pubsub=pubsub_name,
            topic=ledger_topic,
            dapr_http_url=dapr_url,
            background_worker=background_worker,
            outbox_interval=outbox_interval,
            attest_interval=attest_interval,
            run_on_start=background_worker,
        )
        ledger = runtime.get_ledger(resolved_ledger_id, schema=AppConfig, stream_key="key")
        await ledger.ensure_indexes()
        with contextlib.suppress(Exception):
            await ledger.verify_all()

        app.state.runtime = runtime
        app.state.ledger = ledger
        app.state.signer = resolved_signer
        app.state.authenticator = authenticator or Authenticator.from_env()
        app.state.mongo_client = mongo_client
        try:
            yield
        finally:
            await runtime.close()
            if mongo_client is not None:
                res = mongo_client.close()
                if inspect.isawaitable(res):
                    await res

    app = FastAPI(
        title="config-ledger",
        description="Append-only, hash-chained, cryptographically signed configuration ledger powered by dapr-ledger.",
        version=dapr_ledger.__version__,
        lifespan=lifespan,
    )

    def _get_ledger(request: Request) -> Ledger[AppConfig]:
        return request.app.state.ledger

    @app.get("/health")
    async def health(request: Request):
        runtime: LedgerRuntime = request.app.state.runtime
        ledger: Ledger[AppConfig] = request.app.state.ledger
        worker = runtime.background_worker
        worker_stats = (
            {
                "running": worker.is_running,
                "outbox_ticks": worker.stats.outbox_ticks,
                "retried_published": worker.stats.retried_published,
                "attest_ticks": worker.stats.attest_ticks,
                "attestations_published": worker.stats.attestations_published,
                "errors": worker.stats.errors,
            }
            if worker is not None
            else None
        )
        return {
            "status": "ok",
            "service": "config-ledger",
            "app_id": ledger.app_id,
            "ledger_id": ledger.ledger_id,
            "key_id": request.app.state.signer.key_id,
            "algorithm": request.app.state.signer.algorithm,
            "dapr_ledger_version": dapr_ledger.__version__,
            "worker": worker_stats,
        }

    @app.get("/configs", response_model=list[StreamSummary[AppConfig]])
    async def list_configs(
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _get_ledger(request).list_streams()

    @app.get("/configs/verify", response_model=list[StreamSummary[AppConfig]])
    async def verify_all_configs(
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _get_ledger(request).verify_all()

    @app.post("/configs/attest", response_model=AttestResponse)
    async def attest_heads(
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        try:
            published = await _get_ledger(request).publish_head_attestation()
            return AttestResponse(published=published)
        except LedgerRollbackError as exc:
            return AttestResponse(
                published=1,
                rollback_detected_locally=True,
                reasons=exc.reasons,
            )

    @app.get("/configs/{key}", response_model=LedgerEntry[AppConfig])
    async def get_latest_config(
        key: str,
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        try:
            latest = await _get_ledger(request).get_latest(key)
        except LedgerTamperedError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "message": str(exc),
                    "reasons": exc.reasons,
                    "rollback": isinstance(exc, LedgerRollbackError),
                },
            ) from exc
        if latest is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail=f"Config key {key!r} not found"
            )
        return latest

    @app.get("/configs/{key}/history", response_model=list[LedgerEntry[AppConfig]])
    async def get_config_history(
        key: str,
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        try:
            history = await _get_ledger(request).get_history(key)
        except LedgerTamperedError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "message": str(exc),
                    "reasons": exc.reasons,
                    "rollback": isinstance(exc, LedgerRollbackError),
                },
            ) from exc
        if not history:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail=f"Config key {key!r} not found"
            )
        return history

    @app.get("/configs/{key}/verify", response_model=list[VerifiedLedgerEntry[AppConfig]])
    async def verify_config_key(
        key: str,
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        verified = await _get_ledger(request).verify_stream(key)
        if not verified:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail=f"Config key {key!r} not found"
            )
        return verified

    @app.post("/configs/{key}", response_model=LedgerEntry[AppConfig], status_code=status.HTTP_201_CREATED)
    async def append_config(
        key: str,
        body: WriteConfigRequest,
        request: Request,
        auth: AuthenticatedActor = Depends(get_current_actor),
    ):
        payload = AppConfig(key=key, **body.value.model_dump())
        try:
            return await _get_ledger(request).append(payload, actor=auth.actor, notes=body.notes)
        except (ConcurrentWriteError, LedgerTamperedError) as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc

    return app


app = create_app()
