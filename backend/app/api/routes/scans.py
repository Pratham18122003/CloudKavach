"""Scan job routes (/api/scans, /api/scans/{id})."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.aws_account import AWSAccount
from app.models.scan import Scan
from app.models.user import User
from app.schemas.scan import (
    ComparisonFindingItem,
    ScanComparisonCounts,
    ScanComparisonResponse,
    ScanCreateRequest,
    ScanResponse,
)
from app.services.scan_compare import compare_scans, find_previous_completed_scan

router = APIRouter(prefix="/scans", tags=["scans"])


@router.get("", response_model=list[ScanResponse])
def list_scans(
    aws_account_id: uuid.UUID | None = Query(default=None),
    scan_status: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ScanResponse]:
    """List scan jobs owned by the authenticated user with pagination and optional filters."""
    stmt = select(Scan).where(Scan.user_id == current_user.id)
    if aws_account_id is not None:
        stmt = stmt.where(Scan.aws_account_id == aws_account_id)
    if scan_status is not None:
        if scan_status not in {"queued", "running", "completed", "failed"}:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Invalid scan status filter.",
            )
        stmt = stmt.where(Scan.status == scan_status)
    scans = db.scalars(
        stmt.order_by(Scan.created_at.desc()).offset(offset).limit(limit)
    ).all()
    return [ScanResponse.model_validate(scan) for scan in scans]


@router.post("", response_model=ScanResponse, status_code=status.HTTP_201_CREATED)
def create_scan(
    payload: ScanCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanResponse:
    """Queue an asynchronous scan job for an owned AWS account (max 1 active per account)."""
    account_id = db.scalar(
        select(AWSAccount.id).where(
            AWSAccount.id == payload.aws_account_id,
            AWSAccount.user_id == current_user.id,
        )
    )
    if account_id is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="AWS account not found.",
        )

    existing_active = db.scalar(
        select(Scan.id).where(
            Scan.aws_account_id == account_id,
            Scan.status.in_(["queued", "running"]),
        )
    )
    if existing_active is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active scan (queued or running) already exists for this AWS account.",
        )

    scan = Scan(
        user_id=current_user.id,
        aws_account_id=account_id,
        status="queued",
        scan_scope=payload.scope.model_dump(),
    )
    db.add(scan)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An active scan (queued or running) already exists for this AWS account.",
        ) from exc
    db.refresh(scan)
    return ScanResponse.model_validate(scan)


@router.get("/{scan_id}", response_model=ScanResponse)
def get_scan(
    scan_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanResponse:
    """Fetch a single scan owned by the authenticated user."""
    scan = db.scalar(
        select(Scan).where(Scan.id == scan_id, Scan.user_id == current_user.id)
    )
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found.",
        )
    return ScanResponse.model_validate(scan)


@router.get("/{scan_id}/compare", response_model=ScanComparisonResponse)
def compare_scan_with_baseline(
    scan_id: uuid.UUID,
    baseline_scan_id: uuid.UUID | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanComparisonResponse:
    """Compare an owned scan against a baseline scan (new, fixed, still_open)."""
    target_scan = db.scalar(
        select(Scan).where(Scan.id == scan_id, Scan.user_id == current_user.id)
    )
    if target_scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found.",
        )

    baseline_scan: Scan | None = None
    if baseline_scan_id is not None:
        baseline_scan = db.scalar(
            select(Scan).where(
                Scan.id == baseline_scan_id,
                Scan.user_id == current_user.id,
                Scan.aws_account_id == target_scan.aws_account_id,
            )
        )
        if baseline_scan is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Baseline scan not found for this AWS account.",
            )
    else:
        baseline_scan = find_previous_completed_scan(db, target_scan)

    result = compare_scans(db, target_scan=target_scan, baseline_scan=baseline_scan)
    return ScanComparisonResponse(
        target_scan=ScanResponse.model_validate(result.target_scan),
        baseline_scan=ScanResponse.model_validate(result.baseline_scan)
        if result.baseline_scan
        else None,
        is_partial_or_failed=result.is_partial_or_failed,
        warning=result.warning,
        score_delta=result.score_delta,
        counts=ScanComparisonCounts(
            new=len(result.new_findings),
            fixed=len(result.fixed_findings),
            still_open=len(result.still_open_findings),
        ),
        new=[ComparisonFindingItem.model_validate(f) for f in result.new_findings],
        fixed=[ComparisonFindingItem.model_validate(f) for f in result.fixed_findings],
        still_open=[ComparisonFindingItem.model_validate(f) for f in result.still_open_findings],
    )
