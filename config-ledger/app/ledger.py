from __future__ import annotations

import base64
import hashlib
import logging
from datetime import datetime, timezone
from typing import Any, Generic, Protocol

import httpx
from pydantic import ValidationError
from pymongo.errors import DuplicateKeyError, OperationFailure

from app.jcs import canonicalize
from app.models import (
    ConfigSummary,
    LedgerEntry,
    LedgerEntryAppendedEvent,
    LedgerEntryData,
    TConfig,
    VerifiedLedgerEntry,
)
from app.signing import Signer

logger = logging.getLogger(__name__)


class ConcurrentWriteError(Exception):
    """Raised when a parallel write races on the same ConfigKey version."""


class EventPublisher(Protocol):
    async def publish(self, topic: str, event: LedgerEntryAppendedEvent) -> None: ...


class DaprEventPublisher:
    def __init__(self, dapr_http_url: str = "http://localhost:3500", pubsub_name: str = "pubsub") -> None:
        self.dapr_http_url = dapr_http_url.rstrip("/")
        self.pubsub_name = pubsub_name

    async def publish(self, topic: str, event: LedgerEntryAppendedEvent) -> None:
        url = f"{self.dapr_http_url}/v1.0/publish/{self.pubsub_name}/{topic}"
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(url, json=event.model_dump(mode="json"))
            resp.raise_for_status()


class TypedLedger(Generic[TConfig]):
    """Append-only, hash-chained, cryptographically signed ledger for a single Pydantic config type."""

    def __init__(
        self,
        *,
        collection: Any,
        config_model: type[TConfig],
        signer: Signer,
        publisher: EventPublisher,
        collection_name: str,
        app_id: str = "config-ledger",
        ledger_module_version: str = "0.2.0",
        topic_name: str = "ledger-entries",
    ) -> None:
        self._collection = collection
        self._config_model = config_model
        self._signer = signer
        self._publisher = publisher
        self.collection_name = collection_name
        self.app_id = app_id
        self.ledger_module_version = ledger_module_version
        self.topic_name = topic_name

    async def ensure_indexes(self) -> None:
        await self._collection.create_index([("key", 1), ("version", 1)], unique=True)
        await self._collection.create_index([("published", 1)])

    async def append(self, key: str, value: TConfig, actor: str, notes: str) -> LedgerEntry[TConfig]:
        actor_clean = actor.strip()
        if not actor_clean:
            raise ValueError("Actor is required")
        notes_clean = notes.strip()
        if not notes_clean:
            raise ValueError("Notes is required")

        validated = self._config_model.model_validate(value)
        client = self._collection.database.client
        try:
            async with await client.start_session() as session:
                async with session.start_transaction():
                    latest = await self._collection.find_one(
                        {"key": key}, sort=[("version", -1)], session=session
                    )
                    if latest is None:
                        version = 1
                        prev_hash: str | None = None
                    else:
                        version = int(latest["version"]) + 1
                        prev_hash = str(latest["entry_hash"])

                    now = datetime.now(timezone.utc).replace(microsecond=0)
                    timestamp_iso = self._normalize_timestamp(now)
                    value_dict = validated.model_dump(mode="json")
                    digest = self._compute_digest(
                        app_id=self.app_id,
                        ledger_id=self.collection_name,
                        ledger_module_version=self.ledger_module_version,
                        key=key,
                        version=version,
                        value=value_dict,
                        notes=notes_clean,
                        actor=actor_clean,
                        timestamp_iso=timestamp_iso,
                        prev_hash=prev_hash,
                    )
                    entry_hash = digest.hex()
                    sig_bytes = await self._signer.sign(digest)
                    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")

                    doc = {
                        "app_id": self.app_id,
                        "ledger_id": self.collection_name,
                        "ledger_module_version": self.ledger_module_version,
                        "key": key,
                        "version": version,
                        "value": value_dict,
                        "notes": notes_clean,
                        "actor": actor_clean,
                        "timestamp": timestamp_iso,
                        "prev_hash": prev_hash,
                        "entry_hash": entry_hash,
                        "key_id": self._signer.key_id,
                        "algorithm": self._signer.algorithm,
                        "signature": sig_b64,
                        "published": False,
                    }
                    await self._collection.insert_one(doc, session=session)

        except DuplicateKeyError as exc:
            raise ConcurrentWriteError(
                f"Concurrent update detected for key {key!r}; please retry."
            ) from exc
        except OperationFailure as exc:
            if exc.code == 112 or exc.has_error_label("TransientTransactionError"):
                raise ConcurrentWriteError(
                    f"Write conflict for key {key!r}; please retry."
                ) from exc
            raise

        event = self._build_event(doc)
        published = False
        try:
            await self._publisher.publish(self.topic_name, event)
            await self._collection.update_one(
                {"key": key, "version": version},
                {"$set": {"published": True}},
            )
            published = True
        except Exception as exc:
            logger.warning("Deferred publish for %s v%s: %s", key, version, exc)

        return LedgerEntry[TConfig](
            app_id=self.app_id,
            ledger_id=self.collection_name,
            ledger_module_version=self.ledger_module_version,
            key=key,
            version=version,
            value=validated,
            notes=notes_clean,
            actor=actor_clean,
            timestamp=now,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            key_id=self._signer.key_id,
            algorithm=self._signer.algorithm,
            signature=sig_b64,
            published=published,
        )

    def _build_event(self, doc: dict[str, Any]) -> LedgerEntryAppendedEvent:
        ts_iso = self._normalize_timestamp(doc["timestamp"])
        entry_data = LedgerEntryData(
            app_id=doc.get("app_id", self.app_id),
            ledger_id=doc.get("ledger_id", self.collection_name),
            ledger_module_version=doc.get("ledger_module_version", self.ledger_module_version),
            stream_key=doc["key"],
            version=doc["version"],
            actor=doc["actor"],
            notes=doc["notes"],
            timestamp=ts_iso,
            prev_hash=doc.get("prev_hash"),
            payload=doc["value"],
        )
        return LedgerEntryAppendedEvent(
            event_version=1,
            event_id=doc["entry_hash"],
            entry=entry_data,
            entry_hash=doc["entry_hash"],
            key_id=doc["key_id"],
            algorithm=doc["algorithm"],
            signature=doc["signature"],
        )

    @staticmethod
    def _normalize_timestamp(ts: datetime | str) -> str:
        if isinstance(ts, str):
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        else:
            dt = ts
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")

    @staticmethod
    def _compute_digest(
        *,
        app_id: str,
        ledger_id: str,
        ledger_module_version: str,
        key: str,
        version: int,
        value: dict[str, Any],
        notes: str,
        actor: str,
        timestamp_iso: str,
        prev_hash: str | None,
    ) -> bytes:
        entry_obj = {
            "app_id": app_id,
            "ledger_id": ledger_id,
            "ledger_module_version": ledger_module_version,
            "stream_key": key,
            "version": version,
            "actor": actor,
            "notes": notes,
            "timestamp": timestamp_iso,
            "prev_hash": prev_hash,
            "payload": value,
        }
        return hashlib.sha256(canonicalize(entry_obj)).digest()

    async def retry_unpublished(self) -> int:
        cursor = self._collection.find({"published": False}, sort=[("key", 1), ("version", 1)])
        docs = await cursor.to_list(length=None)
        retried = 0
        for doc in docs:
            event = self._build_event(doc)
            try:
                await self._publisher.publish(self.topic_name, event)
                await self._collection.update_one(
                    {"key": doc["key"], "version": doc["version"]},
                    {"$set": {"published": True}},
                )
                retried += 1
            except Exception as exc:
                logger.warning(
                    "Retry publish failed for %s v%s: %s", doc["key"], doc["version"], exc
                )
        return retried

    async def _verify_chain(self, docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        expected_version = 1
        expected_prev_hash: str | None = None

        for doc in docs:
            reasons: list[str] = []
            version = doc.get("version")
            if version != expected_version:
                reasons.append(f"version_gap:expected_{expected_version}_got_{version}")

            if doc.get("prev_hash") != expected_prev_hash:
                reasons.append("prev_hash_mismatch")

            raw_value = doc.get("value")
            canonical_value: dict[str, Any] = raw_value if isinstance(raw_value, dict) else {}
            try:
                validated_val = self._config_model.model_validate(raw_value)
                canonical_value = validated_val.model_dump(mode="json")
            except ValidationError:
                reasons.append("schema_violation")

            raw_notes = doc.get("notes")
            if not isinstance(raw_notes, str) or not raw_notes.strip():
                reasons.append("notes_missing_or_invalid")

            ts_iso = self._normalize_timestamp(doc["timestamp"])
            digest = self._compute_digest(
                app_id=doc.get("app_id", self.app_id),
                ledger_id=doc.get("ledger_id", self.collection_name),
                ledger_module_version=doc.get("ledger_module_version", self.ledger_module_version),
                key=doc["key"],
                version=doc["version"],
                value=canonical_value,
                notes=raw_notes if isinstance(raw_notes, str) else "",
                actor=doc["actor"],
                timestamp_iso=ts_iso,
                prev_hash=doc.get("prev_hash"),
            )
            computed_hash = digest.hex()

            if doc.get("entry_hash") != computed_hash:
                reasons.append("entry_hash_mismatch")

            if doc.get("key_id") != self._signer.key_id:
                reasons.append("key_id_mismatch")
            else:
                try:
                    sig_bytes = base64.b64decode(doc["signature"], validate=True)
                    sig_ok = await self._signer.verify(digest, sig_bytes)
                except Exception:
                    sig_ok = False
                if not sig_ok:
                    reasons.append("signature_invalid")

            status = "valid" if not reasons else "tampered"
            results.append({"doc": doc, "status": status, "tamper_reasons": reasons})

            expected_version = (version + 1) if isinstance(version, int) else expected_version + 1
            expected_prev_hash = doc.get("entry_hash")

        return results

    async def get_latest(self, key: str) -> LedgerEntry[TConfig] | dict[str, Any] | None:
        doc = await self._collection.find_one({"key": key}, sort=[("version", -1)])
        if doc is None:
            return None
        clean = dict(doc)
        clean.pop("_id", None)
        try:
            return LedgerEntry[self._config_model].model_validate(clean)
        except ValidationError:
            return clean

    async def get_history(self, key: str) -> list[LedgerEntry[TConfig] | dict[str, Any]]:
        cursor = self._collection.find({"key": key}, sort=[("version", 1)])
        docs = await cursor.to_list(length=None)
        out: list[LedgerEntry[TConfig] | dict[str, Any]] = []
        for doc in docs:
            clean = dict(doc)
            clean.pop("_id", None)
            try:
                out.append(LedgerEntry[self._config_model].model_validate(clean))
            except ValidationError:
                out.append(clean)
        return out

    async def list_configs(self) -> list[ConfigSummary[TConfig]]:
        keys = await self._collection.distinct("key")
        summaries: list[ConfigSummary[TConfig]] = []
        for key in sorted(keys):
            doc = await self._collection.find_one({"key": key}, sort=[("version", -1)])
            if doc is None:
                continue
            summaries.append(
                ConfigSummary(
                    key=key,
                    latest_version=doc["version"],
                    value=doc["value"],
                    actor=doc["actor"],
                    timestamp=doc["timestamp"],
                    key_id=doc["key_id"],
                    algorithm=doc["algorithm"],
                    status="unverified",
                    tamper_reasons=[],
                )
            )
        return summaries

    async def verify_key(self, key: str) -> list[VerifiedLedgerEntry[TConfig]]:
        cursor = self._collection.find({"key": key}, sort=[("version", 1)])
        docs = await cursor.to_list(length=None)
        if not docs:
            return []
        verified = await self._verify_chain(docs)
        out: list[VerifiedLedgerEntry[TConfig]] = []
        for item in verified:
            doc = dict(item["doc"])
            doc.pop("_id", None)
            try:
                entry: LedgerEntry[TConfig] | dict[str, Any] = LedgerEntry[
                    self._config_model
                ].model_validate(doc)
            except ValidationError:
                entry = doc
            out.append(
                VerifiedLedgerEntry[TConfig](
                    entry=entry,
                    status=item["status"],
                    tamper_reasons=item["tamper_reasons"],
                )
            )
        return out

    async def verify_all(self) -> list[ConfigSummary[TConfig]]:
        keys = await self._collection.distinct("key")
        summaries: list[ConfigSummary[TConfig]] = []
        for key in sorted(keys):
            cursor = self._collection.find({"key": key}, sort=[("version", 1)])
            docs = await cursor.to_list(length=None)
            if not docs:
                continue
            verified = await self._verify_chain(docs)
            all_reasons: list[str] = []
            for item in verified:
                for r in item["tamper_reasons"]:
                    all_reasons.append(f"v{item['doc'].get('version')}:{r}")
            latest_doc = verified[-1]["doc"]
            status = "valid" if not all_reasons else "tampered"
            summaries.append(
                ConfigSummary(
                    key=key,
                    latest_version=latest_doc["version"],
                    value=latest_doc["value"],
                    actor=latest_doc["actor"],
                    timestamp=latest_doc["timestamp"],
                    key_id=latest_doc["key_id"],
                    algorithm=latest_doc["algorithm"],
                    status=status,
                    tamper_reasons=all_reasons,
                )
            )
        return summaries
