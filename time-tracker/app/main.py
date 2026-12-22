from __future__ import annotations

import contextlib
import inspect
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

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
from dapr_ledger.storage import LedgerStorage, deserialize_stored_entry, stored_entry_to_dict
from dapr_ledger.verification import verify_entry
from fastapi import Depends, FastAPI, HTTPException, Request, status

from app.models import (
    AttestResponse,
    CondensedDaySummary,
    MultiAttestResponse,
    VerifiedDay,
    WorkType,
    WriteVerifiedDayRequest,
    WriteWorkTypeRequest,
    normalize_midnight_utc,
)

logger = logging.getLogger(__name__)


def _optional_float(env_name: str, default: float) -> float | None:
    raw = os.getenv(env_name, "").strip()
    if not raw:
        return default
    if raw.lower() in ("none", "off", "disabled"):
        return None
    return float(raw)


def _parse_allowed_vault_hosts(raw_hosts: str, vault_url: str) -> tuple[str, ...]:
    hosts = [h.strip() for h in raw_hosts.split(",") if h.strip()]
    if hosts:
        return tuple(hosts)
    if vault_url:
        parsed = urlparse(vault_url)
        if parsed.hostname:
            port = parsed.port
            netloc = f"{parsed.hostname}:{port}" if port and port != 443 else parsed.hostname
            return (netloc,)
    return ()


def _parse_allowed_key_names(raw_names: str) -> tuple[str, ...] | None:
    names = tuple(n.strip() for n in raw_names.split(",") if n.strip())
    return names or None


def _build_signer_from_env() -> tuple[Signer, str]:
    vault_url = os.getenv("KEY_VAULT_URL", "").strip()
    backend = os.getenv("SIGNER_BACKEND", "").strip().lower() or ("azure" if vault_url else "local")
    if backend == "azure":
        from dapr_ledger.azure import AzureKeyVaultSigner

        if not vault_url:
            raise ValueError("KEY_VAULT_URL is required when SIGNER_BACKEND=azure")
        key_name = os.getenv("KEY_VAULT_KEY_NAME", "time-tracker-signing").strip() or "time-tracker-signing"
        return AzureKeyVaultSigner(vault_url=vault_url, key_name=key_name), "azure"
    if backend == "local":
        key_path = Path(os.getenv("LOCAL_SIGNING_KEY_PATH", "/data/keys/time-tracker.pem"))
        pub_path = Path(os.getenv("LOCAL_PUBLIC_KEY_PATH", "/data/public-keys/time-tracker.pub.pem"))
        return LocalSigner(key_path, public_key_export_path=pub_path), "local"
    raise ValueError(f"Unsupported SIGNER_BACKEND: {backend!r}")


def _build_key_resolver_from_env() -> tuple[KeyResolver, str]:
    vault_url = os.getenv("KEY_VAULT_URL", "").strip()
    raw_hosts = os.getenv("KEY_VAULT_ALLOWED_HOSTS", "").strip()
    backend = os.getenv("KEY_RESOLVER_BACKEND", "").strip().lower() or (
        "azure" if (raw_hosts or vault_url) else "local"
    )
    if backend == "azure":
        from dapr_ledger.azure import AzureKeyVaultKeyResolver

        hosts = _parse_allowed_vault_hosts(raw_hosts, vault_url)
        if not hosts:
            raise ValueError(
                "KEY_VAULT_ALLOWED_HOSTS or KEY_VAULT_URL is required when KEY_RESOLVER_BACKEND=azure"
            )
        key_names = _parse_allowed_key_names(os.getenv("KEY_VAULT_ALLOWED_KEY_NAMES", ""))
        return (
            AzureKeyVaultKeyResolver(allowed_vault_hosts=hosts, allowed_key_names=key_names),
            "azure",
        )
    if backend == "local":
        pub_path = Path(os.getenv("LOCAL_PUBLIC_KEY_PATH", "/data/public-keys/time-tracker.pub.pem"))
        key_dir = pub_path.parent if pub_path.is_file() or not pub_path.exists() else pub_path
        return LocalPemKeyResolver(key_path=key_dir, reload_interval_seconds=2.0), "local"
    raise ValueError(f"Unsupported KEY_RESOLVER_BACKEND: {backend!r}")


async def _close_obj(obj: Any) -> None:
    if obj is None:
        return
    close_fn = getattr(obj, "close", None)
    if callable(close_fn):
        res = close_fn()
        if inspect.isawaitable(res):
            await res


def _tamper_detail(exc: LedgerTamperedError, *, instance_id: str) -> dict[str, Any]:
    return {
        "message": str(exc),
        "reasons": exc.reasons,
        "rollback": isinstance(exc, LedgerRollbackError),
        "instance_id": instance_id,
    }


def create_app(
    *,
    storage: LedgerStorage | None = None,
    signer: Signer | None = None,
    key_resolver: KeyResolver | None = None,
    publisher: EventPublisher | None = None,
    authenticator: Authenticator | None = None,
    app_id: str | None = None,
    instance_id: str | None = None,
    work_types_ledger_id: str = "work_types",
    verified_days_ledger_id: str = "verified_days",
    verified_days_collection: Any = None,
    background_worker: bool = True,
) -> FastAPI:
    """Create the time-tracker FastAPI application backed by dapr-ledger."""

    resolved_instance_id = instance_id or os.getenv("INSTANCE_ID", "time-tracker-1")

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        resolved_app_id = app_id or os.getenv("APP_ID", "time-tracker")
        mongo_client: Any = None
        resolved_storage = storage
        resolved_vd_col = verified_days_collection
        if resolved_storage is None:
            from pymongo import AsyncMongoClient

            mongo_uri = os.getenv("MONGO_URI", "mongodb://mongodb:27017/")
            mongo_db = os.getenv("MONGO_DB", "hello_dapr")
            mongo_client = AsyncMongoClient(mongo_uri)
            db = mongo_client[mongo_db]
            resolved_storage = MongoLedgerStorage(db)
            if resolved_vd_col is None:
                resolved_vd_col = db[verified_days_ledger_id]

        owns_signer = signer is None
        resolved_signer = signer
        signer_backend = "injected"
        if resolved_signer is None:
            resolved_signer, signer_backend = _build_signer_from_env()

        owns_key_resolver = key_resolver is None
        resolved_key_resolver = key_resolver
        key_resolver_backend = "injected"
        if resolved_key_resolver is None:
            resolved_key_resolver, key_resolver_backend = _build_key_resolver_from_env()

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
        work_types = runtime.get_ledger(work_types_ledger_id, schema=WorkType, stream_key="type")
        verified_days = runtime.get_ledger(
            verified_days_ledger_id, schema=VerifiedDay, stream_key="user"
        )
        for ledger in (work_types, verified_days):
            await ledger.ensure_indexes()
            with contextlib.suppress(Exception):
                await ledger.verify_all()
        if resolved_vd_col is not None:
            with contextlib.suppress(Exception):
                await resolved_vd_col.create_index(
                    [("sk", 1), ("p.date", -1), ("v", -1)],
                    name="verified_days_condensed_idx",
                )

        app.state.runtime = runtime
        app.state.work_types = work_types
        app.state.verified_days = verified_days
        app.state.storage = resolved_storage
        app.state.key_resolver = resolved_key_resolver
        app.state.verified_days_collection = resolved_vd_col
        app.state.signer = resolved_signer
        app.state.signer_backend = signer_backend
        app.state.key_resolver_backend = key_resolver_backend
        app.state.authenticator = authenticator or Authenticator.from_env()
        app.state.mongo_client = mongo_client
        app.state.instance_id = resolved_instance_id
        try:
            yield
        finally:
            await runtime.close()
            if owns_signer:
                await _close_obj(resolved_signer)
            if owns_key_resolver:
                await _close_obj(resolved_key_resolver)
            if mongo_client is not None:
                res = mongo_client.close()
                if inspect.isawaitable(res):
                    await res

    app = FastAPI(
        title="time-tracker",
        description="Append-only, hash-chained, cryptographically signed work-type & time-tracking ledgers powered by dapr-ledger.",
        version=dapr_ledger.__version__,
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def attach_instance_header(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Instance-Id"] = getattr(
            request.app.state, "instance_id", resolved_instance_id
        )
        return response

    def _work_types(request: Request) -> Ledger[WorkType]:
        return request.app.state.work_types

    def _verified_days(request: Request) -> Ledger[VerifiedDay]:
        return request.app.state.verified_days

    def _instance_id(request: Request) -> str:
        return getattr(request.app.state, "instance_id", resolved_instance_id)

    async def _safe_latest(ledger: Ledger[Any], key: str, label: str, inst_id: str) -> Any:
        try:
            latest = await ledger.get_latest(key)
        except LedgerTamperedError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=_tamper_detail(exc, instance_id=inst_id),
            ) from exc
        if latest is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"{label} {key!r} not found",
            )
        return latest

    async def _safe_history(ledger: Ledger[Any], key: str, label: str, inst_id: str) -> list[Any]:
        try:
            history = await ledger.get_history(key)
        except LedgerTamperedError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=_tamper_detail(exc, instance_id=inst_id),
            ) from exc
        if not history:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"{label} {key!r} not found",
            )
        return history

    async def _verify_one(ledger: Ledger[Any], key: str, label: str) -> list[VerifiedLedgerEntry[Any]]:
        verified = await ledger.verify_stream(key)
        if not verified:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"{label} {key!r} not found",
            )
        return verified

    async def _attest_ledger(ledger: Ledger[Any]) -> AttestResponse:
        try:
            published = await ledger.publish_head_attestation()
            return AttestResponse(ledger_id=ledger.ledger_id, published=published)
        except LedgerRollbackError as exc:
            return AttestResponse(
                ledger_id=ledger.ledger_id,
                published=1,
                rollback_detected_locally=True,
                reasons=exc.reasons,
            )

    async def _append_entry(
        ledger: Ledger[Any],
        payload: Any,
        *,
        actor: str,
        notes: str,
        inst_id: str,
    ) -> LedgerEntry[Any]:
        try:
            return await ledger.append(payload, actor=actor, notes=notes)
        except ConcurrentWriteError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "message": str(exc),
                    "conflict": True,
                    "instance_id": inst_id,
                },
            ) from exc
        except LedgerTamperedError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=_tamper_detail(exc, instance_id=inst_id),
            ) from exc
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=str(exc),
            ) from exc

    @app.get("/health")
    async def health(request: Request):
        runtime: LedgerRuntime = request.app.state.runtime
        wt: Ledger[WorkType] = _work_types(request)
        vd: Ledger[VerifiedDay] = _verified_days(request)
        worker = runtime.background_worker
        worker_stats = (
            {
                "running": worker.is_running,
                "outbox_ticks": worker.stats.outbox_ticks,
                "attest_ticks": worker.stats.attest_ticks,
                "attestations_published": worker.stats.attestations_published,
                "errors": worker.stats.errors,
            }
            if worker is not None
            else None
        )
        return {
            "status": "ok",
            "service": "time-tracker",
            "instance_id": _instance_id(request),
            "app_id": wt.app_id,
            "ledgers": [wt.ledger_id, vd.ledger_id],
            "key_id": request.app.state.signer.key_id,
            "algorithm": request.app.state.signer.algorithm,
            "signer_backend": request.app.state.signer_backend,
            "key_resolver_backend": request.app.state.key_resolver_backend,
            "dapr_ledger_version": dapr_ledger.__version__,
            "worker": worker_stats,
        }

    @app.post("/attest", response_model=MultiAttestResponse)
    async def attest_all(
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        wt_res = await _attest_ledger(_work_types(request))
        vd_res = await _attest_ledger(_verified_days(request))
        return MultiAttestResponse(results=[wt_res, vd_res])

    # ── Work Types (work_types ledger) ─────────────────────────────────────────

    @app.get("/work-types", response_model=list[StreamSummary[WorkType]])
    async def list_work_types(
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _work_types(request).list_streams()

    @app.get("/work-types/verify", response_model=list[StreamSummary[WorkType]])
    async def verify_all_work_types(
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _work_types(request).verify_all()

    @app.post("/work-types/attest", response_model=AttestResponse)
    async def attest_work_types(
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _attest_ledger(_work_types(request))

    @app.get("/work-types/{work_type}", response_model=LedgerEntry[WorkType])
    async def get_latest_work_type(
        work_type: str,
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _safe_latest(
            _work_types(request), work_type, "WorkType", _instance_id(request)
        )

    @app.get("/work-types/{work_type}/history", response_model=list[LedgerEntry[WorkType]])
    async def get_work_type_history(
        work_type: str,
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _safe_history(
            _work_types(request), work_type, "WorkType", _instance_id(request)
        )

    @app.get("/work-types/{work_type}/verify", response_model=list[VerifiedLedgerEntry[WorkType]])
    async def verify_work_type(
        work_type: str,
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _verify_one(_work_types(request), work_type, "WorkType")

    @app.post(
        "/work-types/{work_type}",
        response_model=LedgerEntry[WorkType],
        status_code=status.HTTP_201_CREATED,
    )
    async def append_work_type(
        work_type: str,
        body: WriteWorkTypeRequest,
        request: Request,
        auth: AuthenticatedActor = Depends(get_current_actor),
    ):
        payload = WorkType(type=work_type, **body.value.model_dump())
        return await _append_entry(
            _work_types(request),
            payload,
            actor=auth.actor,
            notes=body.notes,
            inst_id=_instance_id(request),
        )

    # ── Verified Days (verified_days ledger) ───────────────────────────────────

    @app.get("/days", response_model=list[StreamSummary[VerifiedDay]])
    async def list_days(
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _verified_days(request).list_streams()

    @app.get("/days/verify", response_model=list[StreamSummary[VerifiedDay]])
    async def verify_all_days(
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _verified_days(request).verify_all()

    async def _load_condensed_days(
        request: Request, *, user: str | None = None
    ) -> list[CondensedDaySummary]:
        """Query MongoDB (or fallback storage) for the newest entry per (user, date)."""
        vd_ledger = _verified_days(request)
        vd_col = request.app.state.verified_days_collection
        groups: list[dict[str, Any]] = []

        if vd_col is not None:
            pipeline: list[dict[str, Any]] = []
            if user is not None:
                pipeline.append({"$match": {"sk": user}})
            pipeline.extend(
                [
                    {"$sort": {"sk": 1, "p.date": -1, "v": -1}},
                    {
                        "$group": {
                            "_id": {"user": "$sk", "date": "$p.date"},
                            "latest": {"$first": "$$ROOT"},
                            "revisions_for_day": {"$sum": 1},
                            "versions": {"$push": "$v"},
                        }
                    },
                    {"$sort": {"_id.user": 1, "_id.date": -1}},
                ]
            )
            cursor = await vd_col.aggregate(pipeline)
            groups = await cursor.to_list(length=None)
        else:
            raw_storage: LedgerStorage = request.app.state.storage
            keys = [user] if user is not None else await raw_storage.list_stream_keys(vd_ledger.ledger_id)
            buckets: dict[tuple[str, str], list[dict[str, Any]]] = {}
            for sk in keys:
                docs = await raw_storage.get_history(vd_ledger.ledger_id, sk)
                for item in docs:
                    doc = item if isinstance(item, dict) else item.model_dump(mode="json")
                    payload = doc.get("payload") or {}
                    day_key = str(payload.get("date") or doc.get("timestamp") or "")
                    buckets.setdefault((sk, day_key), []).append(doc)
            for (sk, day_key), bucket in buckets.items():
                bucket.sort(key=lambda d: int(d.get("version", 0)), reverse=True)
                groups.append(
                    {
                        "_id": {"user": sk, "date": day_key},
                        "latest": bucket[0],
                        "revisions_for_day": len(bucket),
                        "versions": [int(d.get("version", 0)) for d in bucket],
                    }
                )
            groups.sort(key=lambda g: g["_id"]["date"], reverse=True)
            groups.sort(key=lambda g: g["_id"]["user"])

        resolver: KeyResolver = request.app.state.key_resolver
        summaries: list[CondensedDaySummary] = []
        for group in groups:
            raw_latest = dict(group["latest"])
            mongo_id = str(raw_latest.pop("_id")) if "_id" in raw_latest else None
            latest = stored_entry_to_dict(deserialize_stored_entry(raw_latest))
            payload = latest.get("payload") or {}
            raw_entries = payload.get("entries") or []
            entries = [
                (str(e[0]), int(e[1]), int(e[2]), int(e[3]))
                for e in raw_entries
            ]
            raw_date = payload.get("date") or latest.get("timestamp")
            day_dt = normalize_midnight_utc(raw_date)
            ver = await verify_entry(
                latest,
                entry_hash=str(latest.get("entry_hash", "")),
                key_id=str(latest.get("key_id", "")),
                algorithm=str(latest.get("algorithm", "")),
                signature=str(latest.get("signature", "")),
                key_resolver=resolver,
            )
            summaries.append(
                CondensedDaySummary(
                    user=str(latest.get("stream_key") or payload.get("user", "")),
                    date=day_dt,
                    version=int(latest["version"]),
                    revisions_for_day=int(group["revisions_for_day"]),
                    versions_for_day=sorted(int(v) for v in group["versions"]),
                    entries=entries,
                    total_hours=sum(e[3] - e[2] for e in entries),
                    actor=str(latest.get("actor", "")),
                    notes=str(latest.get("notes", "")),
                    timestamp=str(latest.get("timestamp", "")),
                    entry_hash=str(latest.get("entry_hash", "")),
                    key_id=str(latest.get("key_id", "")),
                    algorithm=str(latest.get("algorithm", "")),
                    status="valid" if ver.is_valid else "tampered",
                    tamper_reasons=list(ver.tamper_reasons),
                    mongo_id=mongo_id,
                )
            )
        return summaries

    @app.get("/days/condensed", response_model=list[CondensedDaySummary])
    async def list_condensed_days(
        request: Request,
        user: str | None = None,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _load_condensed_days(request, user=user)

    @app.post("/days/attest", response_model=AttestResponse)
    async def attest_days(
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _attest_ledger(_verified_days(request))

    @app.get("/days/{user}/condensed", response_model=list[CondensedDaySummary])
    async def list_user_condensed_days(
        user: str,
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _load_condensed_days(request, user=user)

    @app.get("/days/{user}", response_model=LedgerEntry[VerifiedDay])
    async def get_latest_day(
        user: str,
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _safe_latest(
            _verified_days(request), user, "VerifiedDay for user", _instance_id(request)
        )

    @app.get("/days/{user}/history", response_model=list[LedgerEntry[VerifiedDay]])
    async def get_day_history(
        user: str,
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _safe_history(
            _verified_days(request), user, "VerifiedDay for user", _instance_id(request)
        )

    @app.get("/days/{user}/verify", response_model=list[VerifiedLedgerEntry[VerifiedDay]])
    async def verify_day(
        user: str,
        request: Request,
        _actor: AuthenticatedActor = Depends(get_current_actor),
    ):
        return await _verify_one(_verified_days(request), user, "VerifiedDay for user")

    @app.post(
        "/days/{user}",
        response_model=LedgerEntry[VerifiedDay],
        status_code=status.HTTP_201_CREATED,
    )
    async def append_day(
        user: str,
        body: WriteVerifiedDayRequest,
        request: Request,
        auth: AuthenticatedActor = Depends(get_current_actor),
    ):
        inst_id = _instance_id(request)
        wt_ledger = _work_types(request)
        resolved_entries: list[tuple[str, int, int, int]] = []
        cached_wt: dict[str, LedgerEntry[WorkType]] = {}

        for item in body.entries:
            latest_wt = cached_wt.get(item.work_type)
            if latest_wt is None:
                latest_wt = await _safe_latest(wt_ledger, item.work_type, "WorkType", inst_id)
                cached_wt[item.work_type] = latest_wt
            resolved_ver = item.version if item.version is not None else latest_wt.version
            if resolved_ver > latest_wt.version:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                    detail=(
                        f"WorkType {item.work_type!r} version {resolved_ver} exceeds latest "
                        f"verified version {latest_wt.version}"
                    ),
                )
            resolved_entries.append((item.work_type, resolved_ver, item.start_hour, item.end_hour))

        payload = VerifiedDay(user=user, date=body.date, entries=resolved_entries)
        return await _append_entry(
            _verified_days(request),
            payload,
            actor=auth.actor,
            notes=body.notes,
            inst_id=inst_id,
        )

    return app


app = create_app()
