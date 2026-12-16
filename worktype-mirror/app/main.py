from __future__ import annotations

import asyncio
import inspect
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import dapr_ledger
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from dapr_ledger import AllowlistPolicy, LocalPemKeyResolver
from dapr_ledger.models import LedgerEntryAppendedEvent
from dapr_ledger.signing import KeyResolver, compute_local_key_id
from dapr_ledger.verification import verify_entry
from fastapi import FastAPI, HTTPException, Request, status
from pydantic import BaseModel, Field, ValidationError

MAX_REJECTED_HISTORY = 50


class WorkTypePayload(BaseModel):
    """Expected WorkType payload shape on the work_types ledger."""

    type: str = Field(..., min_length=1, max_length=128)
    label: str = Field(..., min_length=1, max_length=128)
    color: str = Field(..., min_length=1, max_length=32)


def _trusted_key_ids(pub_path: Path | None) -> list[str]:
    if pub_path is None or not pub_path.exists():
        return []
    pem_files = sorted(pub_path.glob("*.pem")) if pub_path.is_dir() else [pub_path]
    ids: list[str] = []
    for pem in pem_files:
        try:
            key = serialization.load_pem_public_key(pem.read_bytes())
        except Exception:
            continue
        if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1):
            kid, _ = compute_local_key_id(key)
            ids.append(kid)
    return ids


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


def _build_key_resolver_from_env() -> tuple[KeyResolver, str, tuple[str, ...]]:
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
        key_names = tuple(
            n.strip() for n in os.getenv("KEY_VAULT_ALLOWED_KEY_NAMES", "").split(",") if n.strip()
        )
        return (
            AzureKeyVaultKeyResolver(
                allowed_vault_hosts=hosts,
                allowed_key_names=key_names or None,
            ),
            "azure",
            hosts,
        )
    if backend == "local":
        pub_path = Path(
            os.getenv("LOCAL_PUBLIC_KEY_PATH", "/data/public-keys/time-tracker.pub.pem")
        )
        return (
            LocalPemKeyResolver(key_path=pub_path, reload_interval_seconds=2.0),
            "local",
            (),
        )
    raise ValueError(f"Unsupported KEY_RESOLVER_BACKEND: {backend!r}")


def _build_allowlist_policy_from_env() -> AllowlistPolicy | None:
    if os.getenv("ALLOWLIST_JSON", "").strip() or os.getenv("ALLOWLIST_PATH", "").strip():
        return AllowlistPolicy.from_env(reload_interval_seconds=2.0)
    return None


def _trusted_key_ids_for_app(app_state: Any) -> list[str]:
    policy: AllowlistPolicy | None = getattr(app_state, "allowlist_policy", None)
    if policy is not None:
        entry = policy.config.apps.get(app_state.expected_app_id)
        if entry is not None:
            return list(entry.key_ids)
    pub_path: Path | None = getattr(app_state, "public_key_path", None)
    if pub_path is not None:
        return _trusted_key_ids(pub_path)
    return list(getattr(app_state, "allowed_vault_hosts", ()))


def _new_stats() -> dict[str, int]:
    return {
        "accepted": 0,
        "rejected": 0,
        "duplicates": 0,
        "stale": 0,
        "ignored_other_events": 0,
        "forks_detected": 0,
    }


def create_app(
    *,
    key_resolver: KeyResolver | None = None,
    public_key_path: Path | None = None,
    policy: AllowlistPolicy | None = None,
    expected_app_id: str | None = None,
    expected_ledger_id: str | None = None,
    pubsub_name: str | None = None,
    ledger_topic: str | None = None,
) -> FastAPI:
    """Create the worktype-mirror FastAPI application."""

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        owns_resolver = key_resolver is None
        if key_resolver is not None:
            resolved_resolver = key_resolver
            resolver_backend = "injected"
            allowed_vault_hosts: tuple[str, ...] = ()
            resolved_pub_path = public_key_path
        else:
            resolved_resolver, resolver_backend, allowed_vault_hosts = _build_key_resolver_from_env()
            resolved_pub_path = (
                public_key_path
                or (
                    Path(os.getenv("LOCAL_PUBLIC_KEY_PATH", "/data/public-keys/time-tracker.pub.pem"))
                    if resolver_backend == "local"
                    else None
                )
            )
        resolved_policy = policy if policy is not None else _build_allowlist_policy_from_env()
        app.state.public_key_path = resolved_pub_path
        app.state.key_resolver = resolved_resolver
        app.state.key_resolver_backend = resolver_backend
        app.state.allowed_vault_hosts = allowed_vault_hosts
        app.state.allowlist_policy = resolved_policy
        app.state.expected_app_id = expected_app_id or os.getenv("EXPECTED_APP_ID", "time-tracker")
        app.state.expected_ledger_id = expected_ledger_id or os.getenv(
            "EXPECTED_LEDGER_ID", "work_types"
        )
        app.state.pubsub_name = pubsub_name or os.getenv("DAPR_PUBSUB_NAME", "pubsub")
        app.state.ledger_topic = ledger_topic or os.getenv("LEDGER_TOPIC", "ledger-entries")
        app.state.lock = asyncio.Lock()
        app.state.last_seen = {}
        app.state.rejected = []
        app.state.stats = _new_stats()
        try:
            yield
        finally:
            if owns_resolver:
                close_fn = getattr(resolved_resolver, "close", None)
                if callable(close_fn):
                    res = close_fn()
                    if inspect.isawaitable(res):
                        await res

    app = FastAPI(
        title="worktype-mirror",
        description="In-memory WorkType projection verified exclusively with time-tracker's ES256 public key.",
        version=dapr_ledger.__version__,
        lifespan=lifespan,
    )

    async def _record_rejection(
        request: Request,
        *,
        reasons: list[str],
        app_id: str | None = None,
        ledger_id: str | None = None,
        stream_key: str | None = None,
        version: int | None = None,
        key_id: str | None = None,
        event_id: str | None = None,
    ) -> dict[str, Any]:
        record = {
            "received_at": datetime.now(timezone.utc).isoformat(),
            "reasons": reasons,
            "app_id": app_id,
            "ledger_id": ledger_id,
            "stream_key": stream_key,
            "version": version,
            "key_id": key_id,
            "event_id": event_id,
        }
        async with request.app.state.lock:
            request.app.state.stats["rejected"] += 1
            request.app.state.rejected.insert(0, record)
            del request.app.state.rejected[MAX_REJECTED_HISTORY:]
        return record

    @app.get("/health")
    async def health(request: Request):
        async with request.app.state.lock:
            stream_count = len(request.app.state.last_seen)
            stats = dict(request.app.state.stats)
        return {
            "status": "ok",
            "service": "worktype-mirror",
            "expected_app_id": request.app.state.expected_app_id,
            "expected_ledger_id": request.app.state.expected_ledger_id,
            "key_resolver_backend": request.app.state.key_resolver_backend,
            "trusted_key_ids": _trusted_key_ids_for_app(request.app.state),
            "stream_count": stream_count,
            "stats": stats,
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
        try:
            body = await request.json()
        except Exception:
            await _record_rejection(request, reasons=["malformed_json"])
            return {"status": "DROP"}

        payload = body.get("data", body) if isinstance(body, dict) else body
        if not isinstance(payload, dict):
            await _record_rejection(request, reasons=["malformed_event"])
            return {"status": "DROP"}

        if payload.get("event_type") == "head_attestation":
            async with request.app.state.lock:
                request.app.state.stats["ignored_other_events"] += 1
            return {"status": "SUCCESS", "ignored": True}

        try:
            event = LedgerEntryAppendedEvent.model_validate(payload)
        except ValidationError:
            await _record_rejection(
                request,
                reasons=["invalid_event_schema"],
                event_id=payload.get("event_id") if isinstance(payload.get("event_id"), str) else None,
            )
            return {"status": "DROP"}

        if event.entry.ledger_id != request.app.state.expected_ledger_id:
            async with request.app.state.lock:
                request.app.state.stats["ignored_other_events"] += 1
            return {"status": "SUCCESS", "ignored": True}

        if event.entry.app_id != request.app.state.expected_app_id:
            await _record_rejection(
                request,
                reasons=["unauthorized_app"],
                app_id=event.entry.app_id,
                ledger_id=event.entry.ledger_id,
                stream_key=event.entry.stream_key,
                version=event.entry.version,
                key_id=event.key_id,
                event_id=event.event_id,
            )
            return {"status": "DROP"}

        allowlist_policy: AllowlistPolicy | None = request.app.state.allowlist_policy
        if allowlist_policy is not None:
            allowed, deny_reason = allowlist_policy.is_authorized(
                event.entry.app_id, event.entry.ledger_id, event.key_id
            )
            if not allowed:
                await _record_rejection(
                    request,
                    reasons=["unauthorized_key"],
                    app_id=event.entry.app_id,
                    ledger_id=event.entry.ledger_id,
                    stream_key=event.entry.stream_key,
                    version=event.entry.version,
                    key_id=event.key_id,
                    event_id=event.event_id,
                )
                return {"status": "DROP"}

        ver_result = await verify_entry(
            event.entry,
            entry_hash=event.entry_hash,
            key_id=event.key_id,
            algorithm=event.algorithm,
            signature=event.signature,
            key_resolver=request.app.state.key_resolver,
        )
        if not ver_result.is_valid:
            await _record_rejection(
                request,
                reasons=ver_result.tamper_reasons,
                app_id=event.entry.app_id,
                ledger_id=event.entry.ledger_id,
                stream_key=event.entry.stream_key,
                version=event.entry.version,
                key_id=event.key_id,
                event_id=event.event_id,
            )
            return {"status": "DROP"}

        try:
            wt = WorkTypePayload.model_validate(event.entry.payload)
        except ValidationError:
            await _record_rejection(
                request,
                reasons=["invalid_worktype_payload"],
                app_id=event.entry.app_id,
                ledger_id=event.entry.ledger_id,
                stream_key=event.entry.stream_key,
                version=event.entry.version,
                key_id=event.key_id,
                event_id=event.event_id,
            )
            return {"status": "DROP"}

        if wt.type != event.entry.stream_key:
            await _record_rejection(
                request,
                reasons=["stream_key_payload_mismatch"],
                app_id=event.entry.app_id,
                ledger_id=event.entry.ledger_id,
                stream_key=event.entry.stream_key,
                version=event.entry.version,
                key_id=event.key_id,
                event_id=event.event_id,
            )
            return {"status": "DROP"}

        stream_key = event.entry.stream_key
        now_iso = datetime.now(timezone.utc).isoformat()
        fork_detected = False

        async with request.app.state.lock:
            existing = request.app.state.last_seen.get(stream_key)
            if existing is not None:
                if event.entry.version < existing["version"]:
                    request.app.state.stats["stale"] += 1
                    return {"status": "SUCCESS", "stale": True}
                if event.entry.version == existing["version"]:
                    if existing["entry_hash"] == event.entry_hash:
                        request.app.state.stats["duplicates"] += 1
                        return {"status": "SUCCESS", "duplicate": True}
                    request.app.state.stats["forks_detected"] += 1
                    fork_detected = True

            if not fork_detected:
                request.app.state.last_seen[stream_key] = {
                    "stream_key": stream_key,
                    "version": event.entry.version,
                    "entry_hash": event.entry_hash,
                    "prev_hash": event.entry.prev_hash,
                    "actor": event.entry.actor,
                    "notes": event.entry.notes,
                    "timestamp": event.entry.timestamp,
                    "key_id": event.key_id,
                    "algorithm": event.algorithm,
                    "payload": wt.model_dump(),
                    "verified": True,
                    "received_at": now_iso,
                }
                request.app.state.stats["accepted"] += 1
                return {"status": "SUCCESS"}

        await _record_rejection(
            request,
            reasons=[f"fork_detected:v{event.entry.version}"],
            app_id=event.entry.app_id,
            ledger_id=event.entry.ledger_id,
            stream_key=stream_key,
            version=event.entry.version,
            key_id=event.key_id,
            event_id=event.event_id,
        )
        return {"status": "DROP"}

    @app.get("/work-types")
    async def list_last_seen_work_types(request: Request):
        async with request.app.state.lock:
            items = sorted(request.app.state.last_seen.values(), key=lambda x: x["stream_key"])
            stats = dict(request.app.state.stats)
        return {
            "items": items,
            "count": len(items),
            "trusted_key_ids": _trusted_key_ids_for_app(request.app.state),
            "expected_app_id": request.app.state.expected_app_id,
            "expected_ledger_id": request.app.state.expected_ledger_id,
            "stats": stats,
        }

    @app.get("/work-types/{stream_key}")
    async def get_last_seen_work_type(stream_key: str, request: Request):
        async with request.app.state.lock:
            item = request.app.state.last_seen.get(stream_key)
        if item is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"WorkType stream {stream_key!r} not seen yet",
            )
        return item

    @app.get("/rejected")
    async def list_rejected_events(request: Request):
        async with request.app.state.lock:
            return list(request.app.state.rejected)

    @app.post("/reset")
    async def reset_projection(request: Request):
        async with request.app.state.lock:
            request.app.state.last_seen.clear()
            request.app.state.rejected.clear()
            request.app.state.stats = _new_stats()
        return {"reset": True}

    return app


app = create_app()
