from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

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


def init_local_keys(
    *,
    key_path: Path,
    public_key_path: Path,
    allowlist_path: Path,
    checkpoint_dir: Path,
    app_id: str = "config-ledger",
    ledger_id: str = "app_config_ledger",
    checkpoint_uid: int = 65532,
    checkpoint_gid: int = 65532,
) -> dict[str, object]:
    """Ensure local ES256 keypair, exported public PEM, strict allowlist, and checkpoint dir exist."""
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(checkpoint_dir, 0o755)
        os.chown(checkpoint_dir, checkpoint_uid, checkpoint_gid)
    except PermissionError:
        pass

    signer = LocalSigner(key_path, public_key_export_path=public_key_path)
    try:
        os.chmod(public_key_path, 0o644)
    except OSError:
        pass

    if allowlist_path.exists():
        cfg = AllowlistConfig.model_validate_json(allowlist_path.read_text(encoding="utf-8"))
    else:
        cfg = AllowlistConfig(allow_all_local=False)

    entry = cfg.apps.get(app_id)
    if entry is None:
        entry = AppAllowlistEntry(ledgers=[ledger_id], key_ids=[signer.key_id])
    else:
        ledgers = list(entry.ledgers)
        if ledger_id not in ledgers:
            ledgers.append(ledger_id)
        key_ids = list(entry.key_ids)
        if signer.key_id not in key_ids:
            key_ids.append(signer.key_id)
        entry = AppAllowlistEntry(ledgers=ledgers, key_ids=key_ids)

    cfg.apps[app_id] = entry
    cfg.allow_all_local = False
    cfg.expected_start_versions.setdefault(f"{app_id}/{ledger_id}/*", 1)

    _atomic_write_text(
        allowlist_path,
        json.dumps(cfg.model_dump(mode="json"), indent=2) + "\n",
        mode=0o644,
    )

    return {
        "app_id": app_id,
        "ledger_id": ledger_id,
        "key_id": signer.key_id,
        "key_path": str(key_path),
        "public_key_path": str(public_key_path),
        "allowlist_path": str(allowlist_path),
        "checkpoint_dir": str(checkpoint_dir),
    }


def main() -> None:
    result = init_local_keys(
        key_path=Path(os.getenv("SIGNING_KEY_PATH", "/data/keys/config-ledger.pem")),
        public_key_path=Path(
            os.getenv("PUBLIC_KEY_EXPORT_PATH", "/data/public-keys/config-ledger.pub.pem")
        ),
        allowlist_path=Path(os.getenv("ALLOWLIST_PATH", "/data/config/allowlist.json")),
        checkpoint_dir=Path(os.getenv("CHECKPOINT_DIR", "/data/checkpoint-store")),
        app_id=os.getenv("APP_ID", "config-ledger"),
        ledger_id=os.getenv("LEDGER_ID", "app_config_ledger"),
        checkpoint_uid=int(os.getenv("CHECKPOINT_UID", "65532")),
        checkpoint_gid=int(os.getenv("CHECKPOINT_GID", "65532")),
    )
    print(json.dumps(result, indent=2), flush=True)


if __name__ == "__main__":
    main()
