from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class AppConfigInput(BaseModel):
    """Configuration fields supplied by callers when appending a config version."""

    enabled: bool = True
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    max_retries: int = Field(default=3, ge=0, le=20)
    rate_limit_rps: float = Field(default=100.0, gt=0, le=10000)
    maintenance_mode: bool = False


class AppConfig(AppConfigInput):
    """Typed configuration payload stored in the ledger, including stream key."""

    key: str = Field(..., min_length=1, max_length=128)


class WriteConfigRequest(BaseModel):
    value: AppConfigInput
    notes: str = Field(..., min_length=1, max_length=500)


class AttestResponse(BaseModel):
    published: int
    rollback_detected_locally: bool = False
    reasons: list[str] = Field(default_factory=list)
