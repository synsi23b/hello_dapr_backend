from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def normalize_midnight_utc(value: Any) -> datetime:
    """Normalize a date, datetime, or ISO-8601 string to 00:00:00 UTC."""
    if isinstance(value, datetime):
        dt = (
            value.replace(tzinfo=timezone.utc)
            if value.tzinfo is None
            else value.astimezone(timezone.utc)
        )
        return dt.replace(hour=0, minute=0, second=0, microsecond=0)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, 0, 0, 0, tzinfo=timezone.utc)
    if isinstance(value, str):
        raw = value.strip()
        if len(raw) == 10:
            parsed_date = date.fromisoformat(raw)
            return datetime(
                parsed_date.year, parsed_date.month, parsed_date.day, 0, 0, 0, tzinfo=timezone.utc
            )
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        dt = dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        return dt.replace(hour=0, minute=0, second=0, microsecond=0)
    raise ValueError(f"Expected date, datetime, or ISO-8601 string, got {type(value).__name__}")


def today_midnight_utc() -> datetime:
    """Return today's UTC date truncated to 00:00:00."""
    return datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)


class WorkTypeInput(BaseModel):
    """Fields supplied by callers when defining or updating a work type."""

    label: str = Field(..., min_length=1, max_length=128)
    color: str = Field(default="#3b82f6", min_length=1, max_length=32)


class WorkType(WorkTypeInput):
    """Typed work-type payload stored in the work_types ledger, including stream key."""

    model_config = ConfigDict(extra="allow")

    type: str = Field(..., min_length=1, max_length=128)


class WriteWorkTypeRequest(BaseModel):
    value: WorkTypeInput
    notes: str = Field(..., min_length=1, max_length=500)


class TimeBlockInput(BaseModel):
    """One time entry block referencing a work_type and hour range."""

    work_type: str = Field(..., min_length=1, max_length=128)
    version: int | None = Field(default=None, ge=1)
    start_hour: int = Field(..., ge=0, le=23)
    end_hour: int = Field(..., ge=1, le=24)

    @model_validator(mode="after")
    def _validate_hours(self) -> TimeBlockInput:
        if self.start_hour >= self.end_hour:
            raise ValueError("start_hour must be strictly less than end_hour")
        return self


class VerifiedDay(BaseModel):
    """Typed verified-day payload stored in the verified_days ledger."""

    model_config = ConfigDict(extra="allow")

    user: str = Field(..., min_length=1, max_length=128)
    date: datetime = Field(default_factory=today_midnight_utc)
    entries: list[tuple[str, int, int, int]] = Field(..., min_length=1)

    @field_validator("date", mode="before")
    @classmethod
    def _normalize_date(cls, value: Any) -> datetime:
        return normalize_midnight_utc(value)


class WriteVerifiedDayRequest(BaseModel):
    date: datetime = Field(default_factory=today_midnight_utc)
    entries: list[TimeBlockInput] = Field(..., min_length=1)
    notes: str = Field(..., min_length=1, max_length=500)

    @field_validator("date", mode="before")
    @classmethod
    def _normalize_date(cls, value: Any) -> datetime:
        return normalize_midnight_utc(value)


class CondensedDaySummary(BaseModel):
    """Newest verified-day entry per (user, date) from MongoDB aggregation."""

    user: str
    date: datetime
    version: int
    revisions_for_day: int
    versions_for_day: list[int]
    entries: list[tuple[str, int, int, int]]
    total_hours: int
    actor: str
    notes: str
    timestamp: str
    entry_hash: str
    key_id: str
    algorithm: str
    status: Literal["valid", "tampered"] = "valid"
    tamper_reasons: list[str] = Field(default_factory=list)
    mongo_id: str | None = None


class AttestResponse(BaseModel):
    ledger_id: str
    published: int
    rollback_detected_locally: bool = False
    reasons: list[str] = Field(default_factory=list)


class MultiAttestResponse(BaseModel):
    results: list[AttestResponse]
