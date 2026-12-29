"""FinOps waste-detection & heuristic savings API routes (/api/finops)."""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.db.session import get_db
from app.finops import FinOpsConfig, FinOpsScanResult, run_finops_scan
from app.models.aws_account import AWSAccount
from app.models.user import User
from app.schemas.account import validate_region_value

router = APIRouter(prefix="/finops", tags=["finops"])


class FinOpsScanRequest(BaseModel):
    """On-demand FinOps scan payload supporting offline mock mode or owned AWS account."""

    mode: Literal["mock", "aws"] = "mock"
    aws_account_id: uuid.UUID | None = None
    regions: list[str] = Field(default_factory=lambda: ["us-east-1"], max_length=10)
    snapshot_stale_days: int = Field(default=90, ge=1, le=3650)
    ec2_idle_cpu_threshold: float = Field(default=5.0, ge=0.1, le=100.0)
    ec2_lookback_days: int = Field(default=14, ge=1, le=90)
    required_tags: list[str] = Field(default_factory=lambda: ["Owner", "Env", "Service"])


@router.get("/sample", response_model=FinOpsScanResult)
def get_sample_finops_scan(
    region: str | None = Query(default=None),
    regions: str | None = Query(default="us-east-1,us-west-2,ap-south-1"),
    snapshot_stale_days: int = Query(default=90, ge=1, le=3650),
    ec2_idle_cpu_threshold: float = Query(default=5.0, ge=0.1, le=100.0),
    ec2_lookback_days: int = Query(default=14, ge=1, le=90),
    _current_user: User = Depends(get_current_user),
) -> FinOpsScanResult:
    """Return an offline sanitized FinOps waste audit (no AWS credentials required)."""
    raw_regions = (
        [region]
        if region
        else [part.strip() for part in (regions or "us-east-1").split(",") if part.strip()]
    )
    validated_regions = [validate_region_value(r) for r in raw_regions[:10]] or ["us-east-1"]
    settings = get_settings()
    cfg = FinOpsConfig(
        snapshot_stale_days=snapshot_stale_days,
        ec2_idle_cpu_threshold=ec2_idle_cpu_threshold,
        ec2_lookback_days=ec2_lookback_days,
        required_tags=settings.finops_required_tags,
        regions=validated_regions,
    )
    return run_finops_scan(mode="mock", config=cfg)


@router.post("/scan", response_model=FinOpsScanResult)
def execute_finops_scan(
    payload: FinOpsScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FinOpsScanResult:
    """Run a read-only FinOps waste scan in mock mode or against an owned AWS account."""
    validated_regions = [validate_region_value(r) for r in payload.regions] or ["us-east-1"]
    cfg = FinOpsConfig(
        snapshot_stale_days=payload.snapshot_stale_days,
        ec2_idle_cpu_threshold=payload.ec2_idle_cpu_threshold,
        ec2_lookback_days=payload.ec2_lookback_days,
        required_tags=payload.required_tags,
        regions=validated_regions,
    )

    if payload.mode == "mock":
        return run_finops_scan(mode="mock", config=cfg)

    if payload.aws_account_id is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="aws_account_id is required when mode='aws'.",
        )

    account = db.scalar(
        select(AWSAccount).where(
            AWSAccount.id == payload.aws_account_id,
            AWSAccount.user_id == current_user.id,
        )
    )
    if account is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="AWS account not found.",
        )

    if not payload.regions and account.default_region:
        cfg.regions = [account.default_region]

    return run_finops_scan(
        mode="aws",
        config=cfg,
        auth_type=account.auth_type,
        profile_name=account.profile_name,
        role_arn=account.role_arn,
        external_id=account.external_id,
    )
