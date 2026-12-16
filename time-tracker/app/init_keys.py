from __future__ import annotations

import json
import os
import time
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from dapr_ledger import LocalSigner
from dapr_ledger.models import AllowlistConfig, AppAllowlistEntry


def _atomic_write_text(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    try:
        tmp_path.write_text(content, encoding="utf-8")
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)


def _prepare_checkpoint_dir(path: Path, uid: int, gid: int) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chown(path, uid, gid)
    except PermissionError:
        pass
    try:
        os.chmod(path, 0o777)
    except OSError:
        pass


def _write_allowlist(
    allowlist_path: Path,
    *,
    app_id: str,
    ledger_ids: Sequence[str],
    key_id: str,
) -> None:
    if allowlist_path.exists():
        cfg = AllowlistConfig.model_validate_json(allowlist_path.read_text(encoding="utf-8"))
    else:
        cfg = AllowlistConfig(allow_all_local=False)

    entry = cfg.apps.get(app_id)
    if entry is None:
        entry = AppAllowlistEntry(ledgers=list(ledger_ids), key_ids=[key_id])
    else:
        ledgers = list(entry.ledgers)
        for lid in ledger_ids:
            if lid not in ledgers:
                ledgers.append(lid)
        key_ids = list(entry.key_ids)
        if key_id not in key_ids:
            key_ids.append(key_id)
        entry = AppAllowlistEntry(ledgers=ledgers, key_ids=key_ids)

    cfg.apps[app_id] = entry
    cfg.allow_all_local = False
    for lid in ledger_ids:
        cfg.expected_start_versions.setdefault(f"{app_id}/{lid}/*", 1)

    _atomic_write_text(
        allowlist_path,
        json.dumps(cfg.model_dump(mode="json"), indent=2) + "\n",
        mode=0o644,
    )


def init_local_keys(
    *,
    key_path: Path,
    public_key_path: Path,
    allowlist_path: Path,
    checkpoint_dir: Path,
    app_id: str = "time-tracker",
    ledger_ids: Sequence[str] = ("work_types", "verified_days"),
    checkpoint_uid: int = 65532,
    checkpoint_gid: int = 65532,
) -> dict[str, object]:
    """Ensure local ES256 keypair, exported public PEM, strict allowlist, and checkpoint dir exist."""
    _prepare_checkpoint_dir(checkpoint_dir, checkpoint_uid, checkpoint_gid)
    _prepare_checkpoint_dir(checkpoint_dir / "cursors", checkpoint_uid, checkpoint_gid)

    signer = LocalSigner(key_path, public_key_export_path=public_key_path)
    try:
        os.chmod(public_key_path, 0o644)
    except OSError:
        pass

    _write_allowlist(
        allowlist_path,
        app_id=app_id,
        ledger_ids=ledger_ids,
        key_id=signer.key_id,
    )

    return {
        "app_id": app_id,
        "ledger_ids": list(ledger_ids),
        "key_id": signer.key_id,
        "key_path": str(key_path),
        "public_key_path": str(public_key_path),
        "allowlist_path": str(allowlist_path),
        "checkpoint_dir": str(checkpoint_dir),
    }


def _close_quietly(obj: Any) -> None:
    if obj is None:
        return
    close_fn = getattr(obj, "close", None)
    if callable(close_fn):
        close_fn()


def init_azure_keys(
    *,
    vault_url: str,
    key_name: str,
    allowlist_path: Path,
    app_id: str = "time-tracker",
    ledger_ids: Sequence[str] = ("work_types", "verified_days"),
    key_client: Any = None,
    retry_attempts: int = 15,
    retry_delay: float = 1.0,
) -> dict[str, object]:
    """Ensure an EC P-256 signing key exists in Azure Key Vault and record it in allowlist.json."""
    from azure.core.exceptions import ResourceNotFoundError
    from azure.identity import DefaultAzureCredential
    from azure.keyvault.keys import KeyClient, KeyCurveName, KeyOperation

    owned_credential: Any = None
    owned_client: Any = None
    if key_client is None:
        owned_credential = DefaultAzureCredential()
        owned_client = KeyClient(vault_url=vault_url, credential=owned_credential)
        client = owned_client
    else:
        client = key_client

    try:
        key: Any = None
        for attempt in range(retry_attempts):
            try:
                key = client.get_key(key_name)
                break
            except ResourceNotFoundError:
                key = client.create_ec_key(
                    key_name,
                    curve=KeyCurveName.p_256,
                    key_operations=[KeyOperation.sign, KeyOperation.verify],
                )
                break
            except Exception:
                if attempt == retry_attempts - 1:
                    raise
                time.sleep(retry_delay)

        key_id = str(key.id)
        _write_allowlist(
            allowlist_path,
            app_id=app_id,
            ledger_ids=ledger_ids,
            key_id=key_id,
        )
        return {
            "backend": "azure",
            "app_id": app_id,
            "ledger_ids": list(ledger_ids),
            "vault_url": vault_url,
            "key_name": key_name,
            "key_id": key_id,
            "allowlist_path": str(allowlist_path),
        }
    finally:
        _close_quietly(owned_client)
        _close_quietly(owned_credential)


def main() -> None:
    raw_ledgers = os.getenv("LEDGER_IDS", "work_types,verified_days")
    ledger_ids = tuple(item.strip() for item in raw_ledgers.split(",") if item.strip()) or (
        "work_types",
        "verified_days",
    )
    app_id = os.getenv("APP_ID", "time-tracker")
    allowlist_path = Path(os.getenv("ALLOWLIST_PATH", "/data/config/allowlist.json"))

    vault_url = os.getenv("KEY_VAULT_URL", "").strip()
    backend = os.getenv("SIGNER_BACKEND", "").strip().lower() or ("azure" if vault_url else "local")

    if backend == "azure":
        if not vault_url:
            raise ValueError("KEY_VAULT_URL is required when SIGNER_BACKEND=azure")
        key_name = os.getenv("KEY_VAULT_KEY_NAME", "time-tracker-signing").strip() or "time-tracker-signing"
        result = init_azure_keys(
            vault_url=vault_url,
            key_name=key_name,
            allowlist_path=allowlist_path,
            app_id=app_id,
            ledger_ids=ledger_ids,
        )
    elif backend == "local":
        result = init_local_keys(
            key_path=Path(os.getenv("SIGNING_KEY_PATH", "/data/keys/time-tracker.pem")),
            public_key_path=Path(
                os.getenv("PUBLIC_KEY_EXPORT_PATH", "/data/public-keys/time-tracker.pub.pem")
            ),
            allowlist_path=allowlist_path,
            checkpoint_dir=Path(os.getenv("CHECKPOINT_DIR", "/data/checkpoint-store")),
            app_id=app_id,
            ledger_ids=ledger_ids,
            checkpoint_uid=int(os.getenv("CHECKPOINT_UID", "65532")),
            checkpoint_gid=int(os.getenv("CHECKPOINT_GID", "65532")),
        )
    else:
        raise ValueError(f"Unsupported SIGNER_BACKEND: {backend!r}")

    print(json.dumps(result, indent=2), flush=True)


if __name__ == "__main__":
    main()
