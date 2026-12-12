from __future__ import annotations

from datetime import datetime
from typing import Any, Generic, Literal, TypeVar

from pydantic import BaseModel, Field

TConfig = TypeVar("TConfig", bound=BaseModel)


class AppConfig(BaseModel):
    """Well-defined typed configuration schema for the primary ledger."""

    enabled: bool = True
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    max_retries: int = Field(default=3, ge=0, le=20)
    rate_limit_rps: float = Field(default=100.0, gt=0, le=10000)
    maintenance_mode: bool = False


class LedgerEntry(BaseModel, Generic[TConfig]):
    app_id: str = "config-ledger"
    ledger_id: str = "app_config_ledger"
    ledger_module_version: str = "0.2.0"
    key: str
    version: int
    value: TConfig
    notes: str = Field(..., min_length=1, max_length=500)
    actor: str
    timestamp: datetime
    prev_hash: str | None
    entry_hash: str
    key_id: str
    algorithm: str
    signature: str
    published: bool = False


class VerifiedLedgerEntry(BaseModel, Generic[TConfig]):
    entry: LedgerEntry[TConfig] | dict[str, Any]
    status: Literal["valid", "tampered"]
    tamper_reasons: list[str] = Field(default_factory=list)


class ConfigSummary(BaseModel, Generic[TConfig]):
    key: str
    latest_version: int
    value: TConfig | dict
    actor: str
    timestamp: datetime
    key_id: str
    algorithm: str
    status: Literal["unverified", "valid", "tampered"] = "unverified"
    tamper_reasons: list[str] = Field(default_factory=list)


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
