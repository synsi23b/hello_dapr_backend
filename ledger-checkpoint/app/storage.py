from __future__ import annotations

import uuid
from typing import Protocol

from app.models import CheckpointRecord, SecurityIncident, StreamCursor


class BlobAlreadyExistsError(Exception):
    """Raised when conditional blob creation fails because the blob exists."""


class PreconditionFailedError(Exception):
    """Raised when an ETag conditional update fails due to concurrent modification."""


class StorageUnavailableError(Exception):
    """Raised when Blob Storage cannot be reached."""


class CheckpointStorage(Protocol):
    async def ensure_containers(self) -> None: ...

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None: ...

    async def put_checkpoint_if_absent(self, record: CheckpointRecord) -> None: ...

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]: ...

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> str: ...

    async def list_cursors(self) -> list[StreamCursor]: ...

    async def put_incident(self, incident: SecurityIncident) -> None: ...

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]: ...


def checkpoint_blob_name(app_id: str, ledger_id: str, stream_key: str, version: int) -> str:
    return f"{app_id}/{ledger_id}/{stream_key}/{version:010d}.json"


def cursor_blob_name(app_id: str, ledger_id: str, stream_key: str) -> str:
    return f"cursors/{app_id}/{ledger_id}/{stream_key}.json"


def incident_blob_name(detected_at: str, incident_id: str) -> str:
    safe_ts = detected_at.replace(":", "-")
    return f"incidents/{safe_ts}_{incident_id}.json"


class InMemoryCheckpointStorage:
    """In-memory two-container Blob Storage fake for unit tests."""

    def __init__(self) -> None:
        self.checkpoints: dict[str, str] = {}
        self.cursors: dict[str, tuple[str, str]] = {}
        self.incidents: dict[str, str] = {}
        self.fail_next_put_cursor: Exception | None = None

    async def ensure_containers(self) -> None:
        return None

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        raw = self.checkpoints.get(checkpoint_blob_name(app_id, ledger_id, stream_key, version))
        return CheckpointRecord.model_validate_json(raw) if raw is not None else None

    async def put_checkpoint_if_absent(self, record: CheckpointRecord) -> None:
        name = checkpoint_blob_name(
            record.entry.app_id,
            record.entry.ledger_id,
            record.entry.stream_key,
            record.entry.version,
        )
        if name in self.checkpoints:
            raise BlobAlreadyExistsError(f"Checkpoint already exists: {name}")
        self.checkpoints[name] = record.model_dump_json()

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        item = self.cursors.get(cursor_blob_name(app_id, ledger_id, stream_key))
        if item is None:
            return None, None
        raw, etag = item
        return StreamCursor.model_validate_json(raw), etag

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> str:
        if self.fail_next_put_cursor is not None:
            err = self.fail_next_put_cursor
            self.fail_next_put_cursor = None
            raise err
        name = cursor_blob_name(cursor.app_id, cursor.ledger_id, cursor.stream_key)
        existing = self.cursors.get(name)
        if etag is None:
            if existing is not None:
                raise PreconditionFailedError(f"Cursor already exists: {name}")
        else:
            if existing is None or existing[1] != etag:
                raise PreconditionFailedError(f"Cursor ETag mismatch for {name}")
        new_etag = f'"{uuid.uuid4().hex}"'
        self.cursors[name] = (cursor.model_dump_json(), new_etag)
        return new_etag

    async def list_cursors(self) -> list[StreamCursor]:
        out = [StreamCursor.model_validate_json(raw) for raw, _ in self.cursors.values()]
        out.sort(key=lambda c: (c.app_id, c.ledger_id, c.stream_key))
        return out

    async def put_incident(self, incident: SecurityIncident) -> None:
        name = incident_blob_name(incident.detected_at, incident.incident_id)
        self.incidents[name] = incident.model_dump_json()

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        names = sorted(self.incidents.keys(), reverse=True)[:limit]
        return [SecurityIncident.model_validate_json(self.incidents[n]) for n in names]


class AzureBlobCheckpointStorage:
    """Two-container Azure Blob Storage backend (Azurite locally, Managed Identity in Azure)."""

    def __init__(
        self,
        *,
        connection_string: str | None = None,
        account_url: str | None = None,
        checkpoints_container: str = "checkpoints",
        state_container: str = "receiver-state",
    ) -> None:
        from azure.storage.blob.aio import BlobServiceClient

        if connection_string:
            self._service = BlobServiceClient.from_connection_string(connection_string)
        elif account_url:
            from azure.identity.aio import DefaultAzureCredential

            self._service = BlobServiceClient(
                account_url=account_url,
                credential=DefaultAzureCredential(),
            )
        else:
            raise ValueError("Either connection_string or account_url is required")

        self._checkpoints_container = checkpoints_container
        self._state_container = state_container

    async def close(self) -> None:
        await self._service.close()

    async def ensure_containers(self) -> None:
        from azure.core.exceptions import ResourceExistsError

        for container_name in (self._checkpoints_container, self._state_container):
            client = self._service.get_container_client(container_name)
            try:
                await client.create_container()
            except ResourceExistsError:
                pass

    async def get_checkpoint(
        self, app_id: str, ledger_id: str, stream_key: str, version: int
    ) -> CheckpointRecord | None:
        from azure.core.exceptions import ResourceNotFoundError

        blob = self._service.get_blob_client(
            self._checkpoints_container,
            checkpoint_blob_name(app_id, ledger_id, stream_key, version),
        )
        try:
            stream = await blob.download_blob()
            raw = await stream.readall()
        except ResourceNotFoundError:
            return None
        except Exception as exc:
            raise StorageUnavailableError(f"Failed reading checkpoint: {exc}") from exc
        return CheckpointRecord.model_validate_json(raw)

    async def put_checkpoint_if_absent(self, record: CheckpointRecord) -> None:
        from azure.core.exceptions import ResourceExistsError

        name = checkpoint_blob_name(
            record.entry.app_id,
            record.entry.ledger_id,
            record.entry.stream_key,
            record.entry.version,
        )
        blob = self._service.get_blob_client(self._checkpoints_container, name)
        try:
            await blob.upload_blob(
                record.model_dump_json().encode("utf-8"),
                overwrite=False,
                if_none_match="*",
            )
        except ResourceExistsError as exc:
            raise BlobAlreadyExistsError(f"Checkpoint already exists: {name}") from exc
        except Exception as exc:
            if "BlobAlreadyExists" in str(exc) or "ConditionNotMet" in str(exc):
                raise BlobAlreadyExistsError(f"Checkpoint already exists: {name}") from exc
            raise StorageUnavailableError(f"Failed writing checkpoint: {exc}") from exc

    async def get_cursor(
        self, app_id: str, ledger_id: str, stream_key: str
    ) -> tuple[StreamCursor | None, str | None]:
        from azure.core.exceptions import ResourceNotFoundError

        blob = self._service.get_blob_client(
            self._state_container,
            cursor_blob_name(app_id, ledger_id, stream_key),
        )
        try:
            stream = await blob.download_blob()
            raw = await stream.readall()
            etag = stream.properties.etag
        except ResourceNotFoundError:
            return None, None
        except Exception as exc:
            raise StorageUnavailableError(f"Failed reading cursor: {exc}") from exc
        return StreamCursor.model_validate_json(raw), etag

    async def put_cursor(self, cursor: StreamCursor, etag: str | None) -> str:
        from azure.core import MatchConditions
        from azure.core.exceptions import ResourceExistsError, ResourceModifiedError

        name = cursor_blob_name(cursor.app_id, cursor.ledger_id, cursor.stream_key)
        blob = self._service.get_blob_client(self._state_container, name)
        data = cursor.model_dump_json().encode("utf-8")
        try:
            if etag is None:
                resp = await blob.upload_blob(data, overwrite=False, if_none_match="*")
            else:
                resp = await blob.upload_blob(
                    data,
                    overwrite=True,
                    etag=etag,
                    match_condition=MatchConditions.IfNotModified,
                )
            return str(resp.get("etag", ""))
        except (ResourceExistsError, ResourceModifiedError) as exc:
            raise PreconditionFailedError(f"Cursor ETag conflict for {name}") from exc
        except Exception as exc:
            if "ConditionNotMet" in str(exc) or "BlobAlreadyExists" in str(exc):
                raise PreconditionFailedError(f"Cursor ETag conflict for {name}") from exc
            raise StorageUnavailableError(f"Failed writing cursor: {exc}") from exc

    async def list_cursors(self) -> list[StreamCursor]:
        container = self._service.get_container_client(self._state_container)
        cursors: list[StreamCursor] = []
        async for props in container.list_blobs(name_starts_with="cursors/"):
            blob = self._service.get_blob_client(self._state_container, props.name)
            stream = await blob.download_blob()
            raw = await stream.readall()
            cursors.append(StreamCursor.model_validate_json(raw))
        cursors.sort(key=lambda c: (c.app_id, c.ledger_id, c.stream_key))
        return cursors

    async def put_incident(self, incident: SecurityIncident) -> None:
        name = incident_blob_name(incident.detected_at, incident.incident_id)
        blob = self._service.get_blob_client(self._state_container, name)
        try:
            await blob.upload_blob(
                incident.model_dump_json().encode("utf-8"),
                overwrite=False,
                if_none_match="*",
            )
        except Exception as exc:
            raise StorageUnavailableError(f"Failed writing incident: {exc}") from exc

    async def list_incidents(self, limit: int = 100) -> list[SecurityIncident]:
        container = self._service.get_container_client(self._state_container)
        names: list[str] = []
        async for props in container.list_blobs(name_starts_with="incidents/"):
            names.append(props.name)
        names.sort(reverse=True)
        out: list[SecurityIncident] = []
        for name in names[:limit]:
            blob = self._service.get_blob_client(self._state_container, name)
            stream = await blob.download_blob()
            raw = await stream.readall()
            out.append(SecurityIncident.model_validate_json(raw))
        return out
