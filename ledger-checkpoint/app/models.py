from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field


class LedgerEntryData(BaseModel):
    app_id: str = Field(..., min_length=1)
    ledger_id: str = Field(..., min_length=1)
    ledger_module_version: str = Field(..., min_length=1)
    stream_key: str = Field(..., min_length=1)
    version: int = Field(..., ge=1)
    actor: str = Field(..., min_length=1)
    notes: str = Field(..., min_length=1, max_length=500)
    timestamp: str = Field(..., min_length=1)
    prev_hash: str | None
    payload: dict[str, Any]


class LedgerEntryAppendedEvent(BaseModel):
    event_version: int = 1
    event_id: str = Field(..., min_length=1)
    entry: LedgerEntryData
    entry_hash: str = Field(..., min_length=1)
    key_id: str = Field(..., min_length=1)
    algorithm: str = Field(..., min_length=1)
    signature: str = Field(..., min_length=1)


class CheckpointRecord(BaseModel):
    format_version: int = 1
    entry: LedgerEntryData
    entry_hash: str
    checkpoint_hash: str
    prev_checkpoint_hash: str | None
    start_version: int
    key_id: str
    algorithm: str
    signature: str
    accepted_at: str


class StreamCursor(BaseModel):
    app_id: str
    ledger_id: str
    stream_key: str
    start_version: int
    last_version: int
    last_entry_hash: str
    last_checkpoint_hash: str
    status: Literal["active", "halted"] = "active"
    halted_reason: str | None = None
    halted_at: str | None = None
    updated_at: str


class SecurityIncident(BaseModel):
    incident_id: str
    detected_at: str
    reason: str
    app_id: str | None = None
    ledger_id: str | None = None
    stream_key: str | None = None
    version: int | None = None
    key_id: str | None = None
    event_id: str | None = None
    raw_event: dict[str, Any]


class AppAllowlistEntry(BaseModel):
    ledgers: list[str] = Field(default_factory=list)
    key_ids: list[str] = Field(default_factory=list)


class AllowlistConfig(BaseModel):
    apps: dict[str, AppAllowlistEntry] = Field(default_factory=dict)
    expected_start_versions: dict[str, int] = Field(default_factory=dict)
    allow_all_local: bool = False


class MetricsSummary(BaseModel):
    total_streams: int
    active_streams: int
    halted_streams: int
    checkpoints_written: int
    duplicates_accepted: int
    gaps_deferred: int
    incidents_recorded: int
    last_accepted_at: str | None = None
