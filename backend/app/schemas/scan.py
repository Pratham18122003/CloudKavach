"""Pydantic schemas and strict validation for scan creation and status."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.finops.models import FinOpsScanResult
from app.schemas.account import validate_region_value

SERVICE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_]{0,39}$")
CHECK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_]{1,119}$")


def validate_service_name_value(value: str) -> str:
    cleaned = value.strip().lower()
    if not SERVICE_NAME_RE.match(cleaned):
        raise ValueError(f"Invalid AWS service name: {value!r}")
    return cleaned


def validate_check_id_value(value: str) -> str:
    cleaned = value.strip().lower()
    if not CHECK_ID_RE.match(cleaned):
        raise ValueError(f"Invalid Prowler check ID: {value!r}")
    return cleaned


class ScanScope(BaseModel):
    """Validated scope options passed safely to the Prowler CLI."""

    regions: list[str] = Field(default_factory=list, max_length=20)
    services: list[str] = Field(default_factory=list, max_length=30)
    checks: list[str] = Field(default_factory=list, max_length=50)
    include_custom_checks: bool = True
    include_finops: bool = False
    finops_mode: Literal["off", "mock", "aws"] = "off"

    @field_validator("regions")
    @classmethod
    def check_regions(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(validate_region_value(v) for v in values))

    @field_validator("services")
    @classmethod
    def check_services(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(validate_service_name_value(v) for v in values))

    @field_validator("checks")
    @classmethod
    def check_checks(cls, values: list[str]) -> list[str]:
        return list(dict.fromkeys(validate_check_id_value(v) for v in values))


class ScanCreateRequest(BaseModel):
    """Request to queue an asynchronous Prowler scan for an owned AWS account."""

    aws_account_id: uuid.UUID
    scope: ScanScope = Field(default_factory=ScanScope)


class ScanResponse(BaseModel):
    """Scan job status and summary metrics."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    aws_account_id: uuid.UUID
    status: str
    scan_scope: dict[str, Any]
    finops_report: FinOpsScanResult | dict[str, Any] | None = None
    prowler_exit_code: int | None
    score: float | None
    passed_weight: int
    failed_weight: int
    total_findings: int
    failed_findings: int
    error_message: str | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime


class ComparisonFindingItem(BaseModel):
    """Compact finding entry returned inside scan comparison buckets."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    fingerprint: str
    check_id: str
    title: str
    severity: str
    status_code: str
    workflow_status: str
    service: str
    region: str
    resource_id: str


class ScanComparisonCounts(BaseModel):
    new: int
    fixed: int
    still_open: int


class ScanComparisonResponse(BaseModel):
    """Comparison of a target scan against a baseline scan."""

    target_scan: ScanResponse
    baseline_scan: ScanResponse | None
    is_partial_or_failed: bool
    warning: str | None = None
    score_delta: float | None = None
    counts: ScanComparisonCounts
    new: list[ComparisonFindingItem]
    fixed: list[ComparisonFindingItem]
    still_open: list[ComparisonFindingItem]
