from __future__ import annotations

from pydantic import BaseModel, Field, model_validator


class WorkTypeInput(BaseModel):
    """Fields supplied by callers when defining or updating a work type."""

    label: str = Field(..., min_length=1, max_length=128)
    color: str = Field(default="#3b82f6", min_length=1, max_length=32)


class WorkType(WorkTypeInput):
    """Typed work-type payload stored in the work_types ledger, including stream key."""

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

    user: str = Field(..., min_length=1, max_length=128)
    entries: list[tuple[str, int, int, int]] = Field(..., min_length=1)


class WriteVerifiedDayRequest(BaseModel):
    entries: list[TimeBlockInput] = Field(..., min_length=1)
    notes: str = Field(..., min_length=1, max_length=500)


class AttestResponse(BaseModel):
    ledger_id: str
    published: int
    rollback_detected_locally: bool = False
    reasons: list[str] = Field(default_factory=list)


class MultiAttestResponse(BaseModel):
    results: list[AttestResponse]
