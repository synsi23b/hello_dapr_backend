from __future__ import annotations

import asyncio
import hashlib
import os
from pathlib import Path
from typing import Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils


class Signer(Protocol):
    key_id: str
    algorithm: str

    async def sign(self, digest: bytes) -> bytes: ...

    async def verify(self, digest: bytes, signature: bytes) -> bool: ...


class LocalSigner:
    """ECDSA P-256 (ES256) signer backed by a local PEM file.

    Produces IEEE P1363 raw (r || s) 64-byte signatures matching Azure Key Vault ES256.
    """

    algorithm: str = "ES256"

    def __init__(self, key_path: Path, public_key_export_path: Path | None = None) -> None:
        self.key_path = key_path
        if key_path.exists():
            pem_bytes = key_path.read_bytes()
            private_key = serialization.load_pem_private_key(pem_bytes, password=None)
            if not isinstance(private_key, ec.EllipticCurvePrivateKey):
                raise ValueError(f"Expected EC private key in {key_path}")
            self._private_key = private_key
        else:
            key_path.parent.mkdir(parents=True, exist_ok=True)
            self._private_key = ec.generate_private_key(ec.SECP256R1())
            pem_bytes = self._private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            key_path.write_bytes(pem_bytes)
            os.chmod(key_path, 0o600)

        self._public_key = self._private_key.public_key()
        pub_pem = self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if public_key_export_path is not None:
            public_key_export_path.parent.mkdir(parents=True, exist_ok=True)
            public_key_export_path.write_bytes(pub_pem)
            os.chmod(public_key_export_path, 0o644)
        fingerprint = hashlib.sha256(pub_pem).hexdigest()[:12]
        self.key_id = f"local-es256-{fingerprint}"

    async def sign(self, digest: bytes) -> bytes:
        der_sig = self._private_key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        r, s = utils.decode_dss_signature(der_sig)
        return r.to_bytes(32, "big") + s.to_bytes(32, "big")

    async def verify(self, digest: bytes, signature: bytes) -> bool:
        if len(signature) != 64:
            return False
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:], "big")
        der_sig = utils.encode_dss_signature(r, s)
        try:
            self._public_key.verify(der_sig, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
            return True
        except InvalidSignature:
            return False


class AzureKeyVaultSigner:
    """ECDSA P-256 (ES256) signer backed by Azure Key Vault CryptographyClient."""

    algorithm: str = "ES256"

    def __init__(self, vault_url: str, key_name: str) -> None:
        from azure.identity import DefaultAzureCredential
        from azure.keyvault.keys import KeyClient
        from azure.keyvault.keys.crypto import CryptographyClient

        credential = DefaultAzureCredential()
        key_client = KeyClient(vault_url=vault_url, credential=credential)
        key = key_client.get_key(key_name)
        self.key_id = key.id
        self._crypto = CryptographyClient(key, credential=credential)

    async def sign(self, digest: bytes) -> bytes:
        from azure.keyvault.keys.crypto import SignatureAlgorithm

        result = await asyncio.to_thread(self._crypto.sign, SignatureAlgorithm.es256, digest)
        return result.signature

    async def verify(self, digest: bytes, signature: bytes) -> bool:
        from azure.keyvault.keys.crypto import SignatureAlgorithm

        result = await asyncio.to_thread(
            self._crypto.verify, SignatureAlgorithm.es256, digest, signature
        )
        return bool(result.is_valid)


def create_signer() -> Signer:
    backend = os.getenv("SIGNER_BACKEND", "local").strip().lower()
    if backend == "local":
        key_path = Path(os.getenv("LOCAL_SIGNING_KEY_PATH", "/data/keys/signing_key.pem"))
        export_raw = os.getenv("LOCAL_PUBLIC_KEY_EXPORT_PATH", "").strip()
        export_path = Path(export_raw) if export_raw else None
        return LocalSigner(key_path, public_key_export_path=export_path)
    if backend == "azure":
        vault_url = os.environ["AZURE_KEY_VAULT_URL"]
        key_name = os.environ["AZURE_KEY_VAULT_KEY_NAME"]
        return AzureKeyVaultSigner(vault_url=vault_url, key_name=key_name)
    raise ValueError(f"Unsupported SIGNER_BACKEND: {backend!r} (expected 'local' or 'azure')")
