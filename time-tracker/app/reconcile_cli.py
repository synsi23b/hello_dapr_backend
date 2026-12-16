from __future__ import annotations

import argparse
import asyncio
import inspect
import json
import os
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from dapr_ledger import (
    AllowlistPolicy,
    FileCheckpointStorage,
    LedgerRuntime,
    LocalPemKeyResolver,
    LocalSigner,
    cutover_stream_epoch,
    load_worm_checkpoints_for_stream,
    reconcile_stream,
    restore_stream_from_worm,
    verify_worm_azure_blob,
    verify_worm_jsonl,
)
from dapr_ledger.checkpoint import CheckpointStorage
from dapr_ledger.models import AllowlistConfig, StoredLedgerEntry
from dapr_ledger.mongo import MongoLedgerStorage
from dapr_ledger.signing import KeyResolver, Signer
from dapr_ledger.storage import LedgerStorage
from dapr_ledger.verification import verify_entry

from app.models import VerifiedDay, WorkType

DEFAULT_LEDGERS = ("work_types", "verified_days")


class _DeferredOutboxPublisher:
    """Publisher that leaves the outbox pointer for the running time-tracker worker to drain."""

    async def publish(self, topic: str, event: Any) -> None:
        raise RuntimeError("deferred to running time-tracker outbox worker")


def _schema_for_ledger(ledger_id: str) -> tuple[type[Any] | None, str]:
    if ledger_id == "work_types":
        return WorkType, "type"
    if ledger_id == "verified_days":
        return VerifiedDay, "user"
    return None, "stream_key"


def _load_policy(allowlist_path: Path | None) -> AllowlistPolicy:
    if allowlist_path is not None and allowlist_path.exists():
        cfg = AllowlistConfig.model_validate_json(allowlist_path.read_text(encoding="utf-8"))
        return AllowlistPolicy(cfg)
    return AllowlistPolicy.from_env()


async def verify_worm_cmd(
    *,
    checkpoint_dir: Path,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy,
) -> dict[str, Any]:
    report = await verify_worm_jsonl(
        checkpoint_dir / "checkpoints.jsonl",
        key_resolver=key_resolver,
        policy=policy,
    )
    return report.model_dump(mode="json")


async def verify_worm_azure_cmd(
    *,
    connection_string: str | None,
    account_url: str | None,
    checkpoints_container: str,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy,
) -> dict[str, Any]:
    report = await verify_worm_azure_blob(
        connection_string=connection_string,
        account_url=account_url,
        checkpoints_container=checkpoints_container,
        key_resolver=key_resolver,
        policy=policy,
    )
    return report.model_dump(mode="json")


async def check_cmd(
    *,
    app_id: str,
    ledger_ids: list[str],
    stream_key: str | None,
    producer_storage: LedgerStorage,
    checkpoint_storage: CheckpointStorage,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy,
) -> list[dict[str, Any]]:
    targets: list[tuple[str, str]] = []
    if stream_key is not None:
        if len(ledger_ids) != 1:
            raise ValueError("--ledger must specify a single ledger when --stream is set")
        targets = [(ledger_ids[0], stream_key)]
    else:
        cursors = await checkpoint_storage.list_cursors()
        for lid in ledger_ids:
            prod_keys = set(await producer_storage.list_stream_keys(lid))
            worm_keys = {
                c.stream_key for c in cursors if c.app_id == app_id and c.ledger_id == lid
            }
            for sk in sorted(prod_keys | worm_keys):
                targets.append((lid, sk))

    reports: list[dict[str, Any]] = []
    for lid, sk in targets:
        records, cursor, halt_incident = await load_worm_checkpoints_for_stream(
            checkpoint_storage=checkpoint_storage,
            app_id=app_id,
            ledger_id=lid,
            stream_key=sk,
        )
        rep = await reconcile_stream(
            app_id=app_id,
            ledger_id=lid,
            stream_key=sk,
            producer_storage=producer_storage,
            worm_checkpoints=records,
            key_resolver=key_resolver,
            cursor=cursor,
            halt_incident=halt_incident,
            policy=policy,
        )
        reports.append(rep.model_dump(mode="json"))
    return reports


async def restore_cmd(
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    dry_run: bool,
    producer_storage: LedgerStorage,
    checkpoint_storage: CheckpointStorage,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy,
) -> dict[str, Any]:
    records, _, _ = await load_worm_checkpoints_for_stream(
        checkpoint_storage=checkpoint_storage,
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
    )
    res = await restore_stream_from_worm(
        ledger_id=ledger_id,
        stream_key=stream_key,
        producer_storage=producer_storage,
        worm_checkpoints=records,
        key_resolver=key_resolver,
        dry_run=dry_run,
        app_id=app_id,
        policy=policy,
    )
    return res.model_dump(mode="json")


async def repair_tampered_cmd(
    *,
    app_id: str,
    ledger_id: str,
    stream_key: str,
    dry_run: bool,
    producer_storage: LedgerStorage,
    checkpoint_storage: CheckpointStorage,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy,
    target_collection: Any,
) -> dict[str, Any]:
    records, cursor, halt_incident = await load_worm_checkpoints_for_stream(
        checkpoint_storage=checkpoint_storage,
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
    )
    rep = await reconcile_stream(
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=stream_key,
        producer_storage=producer_storage,
        worm_checkpoints=records,
        key_resolver=key_resolver,
        cursor=cursor,
        halt_incident=halt_incident,
        policy=policy,
    )

    worm_by_ver = {rec.entry.version: rec for rec in records}
    corrupted_vers = [
        d.version
        for d in rep.diffs
        if d.status == "producer_corrupted" and d.version in worm_by_ver
    ]

    repaired: list[int] = []
    skipped_unverified: list[int] = []
    for ver in corrupted_vers:
        cp = worm_by_ver[ver]
        if not policy.is_authorized(cp.entry.app_id, cp.entry.ledger_id, cp.key_id):
            skipped_unverified.append(ver)
            continue
        ver_res = await verify_entry(
            cp.entry,
            entry_hash=cp.entry_hash,
            key_id=cp.key_id,
            algorithm=cp.algorithm,
            signature=cp.signature,
            key_resolver=key_resolver,
        )
        if not ver_res.is_valid:
            skipped_unverified.append(ver)
            continue
        repaired.append(ver)
        if not dry_run:
            e = cp.entry
            record = StoredLedgerEntry(
                app_id=e.app_id,
                ledger_id=e.ledger_id,
                ledger_module_version=e.ledger_module_version,
                stream_key=e.stream_key,
                version=e.version,
                actor=e.actor,
                notes=e.notes,
                timestamp=e.timestamp,
                prev_hash=e.prev_hash,
                payload=dict(e.payload),
                entry_hash=cp.entry_hash,
                key_id=cp.key_id,
                algorithm=cp.algorithm,
                signature=cp.signature,
            )
            await target_collection.replace_one(
                {"stream_key": stream_key, "version": ver},
                record.model_dump(mode="json"),
            )

    return {
        "ledger_id": ledger_id,
        "stream_key": stream_key,
        "dry_run": dry_run,
        "repaired_versions": repaired,
        "skipped_unverified_versions": skipped_unverified,
        "initial_classification": rep.classification,
    }


async def cutover_cmd(
    *,
    app_id: str,
    ledger_id: str,
    old_stream_key: str,
    new_stream_key: str,
    actor: str,
    notes: str,
    producer_storage: LedgerStorage,
    checkpoint_storage: CheckpointStorage,
    signer: Signer,
    key_resolver: KeyResolver,
    policy: AllowlistPolicy,
    publisher: Any = None,
) -> dict[str, Any]:
    records, _, halt_incident = await load_worm_checkpoints_for_stream(
        checkpoint_storage=checkpoint_storage,
        app_id=app_id,
        ledger_id=ledger_id,
        stream_key=old_stream_key,
    )
    if not records:
        raise ValueError(
            f"No WORM checkpoints found for {app_id}/{ledger_id}/{old_stream_key!r}"
        )

    latest_cp = records[-1]
    schema, stream_field = _schema_for_ledger(ledger_id)
    extra_payload = dict(latest_cp.entry.payload)
    extra_payload.pop("epoch_cutover", None)
    if stream_field in ("type", "user"):
        extra_payload[stream_field] = new_stream_key

    runtime = LedgerRuntime()
    runtime.configure(
        app_id=app_id,
        storage=producer_storage,
        signer=signer,
        key_resolver=key_resolver,
        publisher=publisher or _DeferredOutboxPublisher(),
        background_worker=False,
    )
    try:
        ledger = runtime.get_ledger(ledger_id, schema=schema, stream_key=stream_field)
        res = await cutover_stream_epoch(
            ledger=ledger,
            old_stream_key=old_stream_key,
            new_stream_key=new_stream_key,
            worm_checkpoints=records,
            key_resolver=key_resolver,
            actor=actor,
            notes=notes,
            halt_incident=halt_incident,
            extra_payload=extra_payload,
            policy=policy,
        )
        return res.model_dump(mode="json")
    finally:
        await runtime.close()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m app.reconcile_cli",
        description="Offline WORM verification & MongoDB ledger reconciliation CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("verify-worm", help="Audit WORM checkpoints.jsonl offline using public keys.")

    p_check = sub.add_parser("check", help="Diff MongoDB streams against WORM checkpoints.")
    p_check.add_argument("--ledger", choices=DEFAULT_LEDGERS, default=None)
    p_check.add_argument("--stream", default=None)

    p_restore = sub.add_parser(
        "restore", help="Restore missing rolled-back entries from WORM into MongoDB."
    )
    p_restore.add_argument("--ledger", choices=DEFAULT_LEDGERS, required=True)
    p_restore.add_argument("--stream", required=True)
    p_restore.add_argument("--dry-run", action="store_true")

    p_repair = sub.add_parser(
        "repair-tampered",
        help="Replace tampered MongoDB entries with verified copies from WORM checkpoints.",
    )
    p_repair.add_argument("--ledger", choices=DEFAULT_LEDGERS, required=True)
    p_repair.add_argument("--stream", required=True)
    p_repair.add_argument("--dry-run", action="store_true")

    p_cutover = sub.add_parser(
        "cutover",
        help="Cut over a halted stream to a new epoch stream anchored to WORM checkpoints.",
    )
    p_cutover.add_argument("--ledger", choices=DEFAULT_LEDGERS, required=True)
    p_cutover.add_argument("--stream", required=True, help="Halted stream key (e.g. alice)")
    p_cutover.add_argument("--to", required=True, help="New epoch stream key (e.g. alice-v2)")
    p_cutover.add_argument("--actor", default="ops@example.com")
    p_cutover.add_argument("--notes", default="recover halted stream")

    return parser


async def _close_obj(obj: Any) -> None:
    if obj is None:
        return
    close_fn = getattr(obj, "close", None)
    if callable(close_fn):
        res = close_fn()
        if inspect.isawaitable(res):
            await res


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


def _build_key_resolver_from_env() -> KeyResolver:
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
        return AzureKeyVaultKeyResolver(
            allowed_vault_hosts=hosts,
            allowed_key_names=key_names or None,
        )
    if backend == "local":
        pub_path = Path(
            os.getenv("LOCAL_PUBLIC_KEY_PATH", "/data/public-keys/time-tracker.pub.pem")
        )
        key_dir = pub_path.parent if pub_path.is_file() or not pub_path.exists() else pub_path
        return LocalPemKeyResolver(key_path=key_dir)
    raise ValueError(f"Unsupported KEY_RESOLVER_BACKEND: {backend!r}")


def _build_checkpoint_storage_from_env() -> tuple[CheckpointStorage, str, str | None, str | None, str]:
    conn_str = os.getenv("AZURE_STORAGE_CONNECTION_STRING", "").strip() or None
    account_url = os.getenv("AZURE_STORAGE_ACCOUNT_URL", "").strip() or None
    checkpoints_container = os.getenv("CHECKPOINTS_CONTAINER", "checkpoints").strip() or "checkpoints"
    incidents_container = os.getenv("INCIDENTS_CONTAINER", "incidents").strip() or "incidents"
    state_container = os.getenv("RECEIVER_STATE_CONTAINER", "receiver-state").strip() or "receiver-state"
    backend = os.getenv("CHECKPOINT_STORAGE_BACKEND", "").strip().lower() or (
        "azure" if (conn_str or account_url) else "file"
    )
    if backend == "azure":
        from dapr_ledger.azure import AzureBlobCheckpointStorage

        storage = AzureBlobCheckpointStorage(
            connection_string=conn_str,
            account_url=account_url,
            checkpoints_container=checkpoints_container,
            incidents_container=incidents_container,
            state_container=state_container,
        )
        return storage, "azure", conn_str, account_url, checkpoints_container
    if backend == "file":
        checkpoint_dir = Path(os.getenv("CHECKPOINT_DIR", "/data/checkpoint-store"))
        return FileCheckpointStorage(checkpoint_dir), "file", None, None, checkpoints_container
    raise ValueError(f"Unsupported CHECKPOINT_STORAGE_BACKEND: {backend!r}")


def _build_signer_from_env() -> Signer:
    vault_url = os.getenv("KEY_VAULT_URL", "").strip()
    backend = os.getenv("SIGNER_BACKEND", "").strip().lower() or ("azure" if vault_url else "local")
    if backend == "azure":
        from dapr_ledger.azure import AzureKeyVaultSigner

        if not vault_url:
            raise ValueError("KEY_VAULT_URL is required when SIGNER_BACKEND=azure")
        key_name = os.getenv("KEY_VAULT_KEY_NAME", "time-tracker-signing").strip() or "time-tracker-signing"
        return AzureKeyVaultSigner(vault_url=vault_url, key_name=key_name)
    if backend == "local":
        signing_key_path = Path(os.getenv("SIGNING_KEY_PATH", "/data/keys/time-tracker.pem"))
        return LocalSigner(signing_key_path)
    raise ValueError(f"Unsupported SIGNER_BACKEND: {backend!r}")


async def _run_cli(args: argparse.Namespace) -> int:
    from pymongo import AsyncMongoClient

    app_id = os.getenv("APP_ID", "time-tracker")
    checkpoint_dir = Path(os.getenv("CHECKPOINT_DIR", "/data/checkpoint-store"))
    allowlist_path = Path(os.getenv("ALLOWLIST_PATH", "/data/config/allowlist.json"))

    key_resolver = _build_key_resolver_from_env()
    policy = _load_policy(allowlist_path)
    cp_storage, storage_backend, conn_str, account_url, checkpoints_container = (
        _build_checkpoint_storage_from_env()
    )

    if args.command == "verify-worm":
        try:
            if storage_backend == "azure":
                out = await verify_worm_azure_cmd(
                    connection_string=conn_str,
                    account_url=account_url,
                    checkpoints_container=checkpoints_container,
                    key_resolver=key_resolver,
                    policy=policy,
                )
            else:
                out = await verify_worm_cmd(
                    checkpoint_dir=checkpoint_dir,
                    key_resolver=key_resolver,
                    policy=policy,
                )
            print(json.dumps(out, indent=2))
            return 0 if out["valid"] else 1
        finally:
            await _close_obj(cp_storage)
            await _close_obj(key_resolver)

    mongo_uri = os.getenv("MONGO_URI", "mongodb://mongodb:27017/")
    mongo_db = os.getenv("MONGO_DB", "hello_dapr")
    mongo_client = AsyncMongoClient(mongo_uri)
    db = mongo_client[mongo_db]
    prod_storage = MongoLedgerStorage(db, auto_create_indexes=False)
    signer: Signer | None = None

    try:
        if args.command == "check":
            ledgers = [args.ledger] if args.ledger else list(DEFAULT_LEDGERS)
            out = await check_cmd(
                app_id=app_id,
                ledger_ids=ledgers,
                stream_key=args.stream,
                producer_storage=prod_storage,
                checkpoint_storage=cp_storage,
                key_resolver=key_resolver,
                policy=policy,
            )
            print(json.dumps(out, indent=2))
            return 0

        if args.command == "restore":
            out = await restore_cmd(
                app_id=app_id,
                ledger_id=args.ledger,
                stream_key=args.stream,
                dry_run=args.dry_run,
                producer_storage=prod_storage,
                checkpoint_storage=cp_storage,
                key_resolver=key_resolver,
                policy=policy,
            )
            print(json.dumps(out, indent=2))
            return 0

        if args.command == "repair-tampered":
            out = await repair_tampered_cmd(
                app_id=app_id,
                ledger_id=args.ledger,
                stream_key=args.stream,
                dry_run=args.dry_run,
                producer_storage=prod_storage,
                checkpoint_storage=cp_storage,
                key_resolver=key_resolver,
                policy=policy,
                target_collection=db[args.ledger],
            )
            print(json.dumps(out, indent=2))
            return 0

        if args.command == "cutover":
            signer = _build_signer_from_env()
            out = await cutover_cmd(
                app_id=app_id,
                ledger_id=args.ledger,
                old_stream_key=args.stream,
                new_stream_key=args.to,
                actor=args.actor,
                notes=args.notes,
                producer_storage=prod_storage,
                checkpoint_storage=cp_storage,
                signer=signer,
                key_resolver=key_resolver,
                policy=policy,
            )
            print(json.dumps(out, indent=2))
            return 0

        return 1
    finally:
        await _close_obj(signer)
        await _close_obj(cp_storage)
        await _close_obj(key_resolver)
        res = mongo_client.close()
        if inspect.isawaitable(res):
            await res


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()
    try:
        code = asyncio.run(_run_cli(args))
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, indent=2), file=sys.stderr)
        sys.exit(1)
    sys.exit(code)


if __name__ == "__main__":
    main()
