"""Pydantic schemas for findings search, details, and dashboard aggregations."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.scan import ScanResponse


class FindingStatusUpdateRequest(BaseModel):
    """Payload to update a finding's triage/remediation workflow status."""

    workflow_status: Literal["open", "in_progress", "resolved", "accepted_risk"]


class FindingBulkStatusUpdateRequest(BaseModel):
    """Batch workflow status update across multiple owned findings."""

    finding_ids: list[uuid.UUID] = Field(min_length=1, max_length=200)
    workflow_status: Literal["open", "in_progress", "resolved", "accepted_risk"]


class FindingBulkStatusUpdateResponse(BaseModel):
    """Summary returned after batch updating findings."""

    updated_count: int
    workflow_status: Literal["open", "in_progress", "resolved", "accepted_risk"]
    finding_ids: list[uuid.UUID]


class FindingSummaryResponse(BaseModel):
    """Finding summary row returned in paginated search results."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    aws_account_id: uuid.UUID
    fingerprint: str
    check_id: str
    title: str
    severity: str
    status_code: str
    is_muted: bool
    is_evaluable: bool
    workflow_status: str
    service: str
    region: str
    resource_id: str
    resource_name: str | None
    created_at: datetime


class FindingDetailResponse(FindingSummaryResponse):
    """Full finding record including description, status detail, remediation, and compliance."""

    finding_uid: str
    description: str | None
    status_detail: str | None
    risk_details: str | None
    remediation_desc: str | None
    remediation_references: list[str]
    resource_type: str | None
    compliance: dict[str, Any]
    first_seen_at: datetime
    last_seen_at: datetime


class FindingListResponse(BaseModel):
    """Paginated findings response."""

    items: list[FindingSummaryResponse]
    total: int
    limit: int
    offset: int


class ChartBucket(BaseModel):
    """Count bucket used by Dashboard severity and service charts."""

    name: str
    count: int


class DashboardSummaryResponse(BaseModel):
    """Dashboard metrics, chart series, FinOps summary, and scan metadata scoped to user."""

    total_accounts: int
    total_scans: int
    latest_scan: ScanResponse | None
    security_score: float | None
    total_findings: int
    failed_findings: int
    severity_breakdown: list[ChartBucket]
    status_breakdown: list[ChartBucket]
    service_breakdown: list[ChartBucket]
    region_breakdown: list[ChartBucket] = []
    workflow_breakdown: list[ChartBucket] = []
    compliance_breakdown: list[ChartBucket] = []
    finops_summary: dict[str, Any] | None = None
    scan_metadata: dict[str, Any] = {}
    recent_scans: list[ScanResponse]
    available_services: list[str]
    available_regions: list[str]
