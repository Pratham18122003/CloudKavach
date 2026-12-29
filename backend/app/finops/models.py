"""Pydantic schemas for CloudKavach FinOps cost-waste detection."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, Field

FinOpsCategory = Literal[
    "unattached_ebs",
    "stale_snapshot",
    "idle_ec2",
    "gp2_to_gp3",
    "missing_tags",
]

ESTIMATE_DISCLAIMER = (
    "Heuristic monthly savings estimate using standard on-demand reference rates; "
    "not guaranteed AWS billing truth."
)


class FinOpsConfig(BaseModel):
    """Configurable thresholds for read-only FinOps waste checks."""

    snapshot_stale_days: int = Field(default=90, ge=1, le=3650)
    ec2_idle_cpu_threshold: float = Field(default=5.0, ge=0.1, le=100.0)
    ec2_lookback_days: int = Field(default=14, ge=1, le=90)
    required_tags: list[str] = Field(default_factory=lambda: ["Owner", "Env", "Service"])
    regions: list[str] = Field(default_factory=lambda: ["us-east-1"])


class FinOpsFinding(BaseModel):
    """Single cost-waste or tagging governance finding."""

    check_id: str
    category: FinOpsCategory
    severity: Literal["High", "Medium", "Low"]
    service: str
    region: str
    resource_id: str
    title: str
    detail: str
    remediation: str
    estimated_monthly_savings_usd: float = Field(ge=0.0)
    is_heuristic_estimate: Literal[True] = True
    tags: dict[str, str] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class FinOpsSummary(BaseModel):
    """Aggregated FinOps waste metrics with explicit heuristic disclaimer."""

    total_findings: int = 0
    by_category: dict[str, int] = Field(default_factory=dict)
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_region: dict[str, int] = Field(default_factory=dict)
    savings_by_category: dict[str, float] = Field(default_factory=dict)
    savings_by_region: dict[str, float] = Field(default_factory=dict)
    resources_scanned: dict[str, int] = Field(default_factory=dict)
    tagged_resources_count: int = 0
    untagged_resources_count: int = 0
    tag_compliance_percent: float = 100.0
    estimated_monthly_savings_usd: float = 0.0
    estimated_annual_savings_usd: float = 0.0
    is_heuristic_estimate: Literal[True] = True
    estimate_disclaimer: str = ESTIMATE_DISCLAIMER


class FinOpsScanResult(BaseModel):
    """Full output of a FinOps scan run."""

    mode: Literal["mock", "aws"]
    account_id: str | None = None
    regions_scanned: list[str] = Field(default_factory=list)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    summary: FinOpsSummary = Field(default_factory=FinOpsSummary)
    findings: list[FinOpsFinding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    scan_metadata: dict[str, Any] = Field(default_factory=dict)
