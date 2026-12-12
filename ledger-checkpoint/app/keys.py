from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Protocol
from urllib.parse import urlparse

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

from app.models import AllowlistConfig


class KeyResolutionTransientError(Exception):
    """Raised when a key backend is temporarily unreachable."""


class KeyNotFoundError(Exception):
    """Raised when a signing key version cannot be found or is invalid."""


class KeyResolver(Protocol):
    async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey: ...


def verify_es256_signature(
    public_key: ec.EllipticCurvePublicKey, digest: bytes, sig_b64: str
) -> bool:
    try:
        signature = base64.b64decode(sig_b64, validate=True)
    except Exception:
        return False
    if len(signature) != 64:
        return False
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:], "big")
    der_sig = utils.encode_dss_signature(r, s)
    try:
        public_key.verify(der_sig, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return True
    except InvalidSignature:
        return False


class AllowlistPolicy:
    """Enforces app_id -> (allowed ledger_ids + approved key_ids) and optional start version pins."""

    def __init__(self, config: AllowlistConfig) -> None:
        self.config = config

    def is_authorized(self, app_id: str, ledger_id: str, key_id: str) -> tuple[bool, str | None]:
        if self.config.allow_all_local and not self.config.apps:
            return True, None
        entry = self.config.apps.get(app_id)
        if entry is None:
            return False, f"unauthorized_app_id:{app_id}"
        if ledger_id not in entry.ledgers:
            return False, f"unauthorized_ledger_id:{app_id}/{ledger_id}"
        if key_id not in entry.key_ids:
            return False, f"unauthorized_key_id:{key_id}"
        return True, None

    def expected_start_version(self, app_id: str, ledger_id: str, stream_key: str) -> int | None:
        pins = self.config.expected_start_versions
        for candidate in (
            f"{app_id}/{ledger_id}/{stream_key}",
            f"{app_id}/{ledger_id}/*",
            f"{app_id}/*/*",
        ):
            if candidate in pins:
                return pins[candidate]
        return None

    @classmethod
    def from_env(cls) -> AllowlistPolicy:
        raw_json = os.getenv("ALLOWLIST_JSON", "").strip()
        raw_path = os.getenv("ALLOWLIST_PATH", "").strip()
        backend = os.getenv("KEY_RESOLVER_BACKEND", "local").strip().lower()

        if raw_json:
            return cls(AllowlistConfig.model_validate_json(raw_json))
        if raw_path:
            data = json.loads(Path(raw_path).read_text(encoding="utf-8"))
            return cls(AllowlistConfig.model_validate(data))
        if backend == "azure":
            raise ValueError(
                "ALLOWLIST_JSON or ALLOWLIST_PATH is required when KEY_RESOLVER_BACKEND=azure"
            )
        return cls(AllowlistConfig(allow_all_local=True))


class LocalPemKeyResolver:
    """Resolves ES256 public keys from local PEM file(s) for local debugging."""

    def __init__(self, key_path: Path | None = None, keys_by_id: dict[str, Path] | None = None) -> None:
        self._key_path = key_path
        self._keys_by_id = dict(keys_by_id or {})
        self._cache: dict[str, ec.EllipticCurvePublicKey] = {}
        self._fallback_key: ec.EllipticCurvePublicKey | None = None

    @staticmethod
    def _load_pem(path: Path) -> tuple[str, ec.EllipticCurvePublicKey]:
        pub_bytes = path.read_bytes()
        key = serialization.load_pem_public_key(pub_bytes)
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise KeyNotFoundError(f"Expected EC public key in {path}")
        canonical_pub = key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        fingerprint = hashlib.sha256(canonical_pub).hexdigest()[:12]
        return f"local-es256-{fingerprint}", key

    def _scan_path(self) -> None:
        if self._key_path is None or not self._key_path.exists():
            return
        if self._key_path.is_dir():
            for pem_file in sorted(self._key_path.glob("*.pem")):
                key_id, pub_key = self._load_pem(pem_file)
                self._cache[key_id] = pub_key
                self._cache[pem_file.stem] = pub_key
                if self._fallback_key is None:
                    self._fallback_key = pub_key
        else:
            key_id, pub_key = self._load_pem(self._key_path)
            self._cache[key_id] = pub_key
            self._fallback_key = pub_key

    async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey:
        if key_id in self._cache:
            return self._cache[key_id]
        if key_id in self._keys_by_id:
            path = self._keys_by_id[key_id]
            if not path.exists():
                raise KeyNotFoundError(f"Public key file missing for {key_id}: {path}")
            _, pub_key = self._load_pem(path)
            self._cache[key_id] = pub_key
            return pub_key
        self._scan_path()
        if key_id in self._cache:
            return self._cache[key_id]
        if self._fallback_key is not None:
            return self._fallback_key
        raise KeyNotFoundError(f"Local public key not found for {key_id}")


class AzureKeyVaultKeyResolver:
    """Resolves ES256 public keys from Azure Key Vault by exact versioned key_id."""

    def __init__(self) -> None:
        from azure.identity import DefaultAzureCredential

        self._credential = DefaultAzureCredential()
        self._clients: dict[str, object] = {}
        self._cache: dict[str, ec.EllipticCurvePublicKey] = {}

    @staticmethod
    def _parse_key_id(key_id: str) -> tuple[str, str, str]:
        parsed = urlparse(key_id)
        parts = [p for p in parsed.path.split("/") if p]
        if parsed.scheme != "https" or not parsed.netloc or len(parts) != 3 or parts[0] != "keys":
            raise KeyNotFoundError(f"Invalid versioned Key Vault key_id: {key_id}")
        vault_url = f"https://{parsed.netloc}"
        return vault_url, parts[1], parts[2]

    def _get_client(self, vault_url: str):
        if vault_url not in self._clients:
            from azure.keyvault.keys import KeyClient

            self._clients[vault_url] = KeyClient(vault_url=vault_url, credential=self._credential)
        return self._clients[vault_url]

    async def get_public_key(self, key_id: str) -> ec.EllipticCurvePublicKey:
        if key_id in self._cache:
            return self._cache[key_id]

        vault_url, key_name, key_version = self._parse_key_id(key_id)
        client = self._get_client(vault_url)

        from azure.core.exceptions import HttpResponseError, ResourceNotFoundError

        try:
            kv_key = await asyncio.to_thread(client.get_key, key_name, version=key_version)
        except ResourceNotFoundError as exc:
            raise KeyNotFoundError(f"Key Vault key not found: {key_id}") from exc
        except HttpResponseError as exc:
            if exc.status_code in (403, 404):
                raise KeyNotFoundError(f"Key Vault key inaccessible: {key_id}") from exc
            raise KeyResolutionTransientError(f"Key Vault error for {key_id}: {exc}") from exc
        except Exception as exc:
            raise KeyResolutionTransientError(f"Key Vault unavailable for {key_id}: {exc}") from exc

        jwk = kv_key.key
        if not jwk or not jwk.x or not jwk.y:
            raise KeyNotFoundError(f"Key Vault key {key_id} has no EC public coordinates")

        x = int.from_bytes(jwk.x, "big")
        y = int.from_bytes(jwk.y, "big")
        pub_key = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
        self._cache[key_id] = pub_key
        return pub_key


def create_key_resolver() -> KeyResolver:
    backend = os.getenv("KEY_RESOLVER_BACKEND", "local").strip().lower()
    if backend == "local":
        raw_path = os.getenv("LOCAL_PUBLIC_KEY_PATH", "/data/public-keys/local-es256.pub.pem")
        return LocalPemKeyResolver(key_path=Path(raw_path))
    if backend == "azure":
        return AzureKeyVaultKeyResolver()
    raise ValueError(f"Unsupported KEY_RESOLVER_BACKEND: {backend!r} (expected 'local' or 'azure')")
