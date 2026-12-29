"""Findings search, filter, and detail routes (/api/findings, /api/findings/{id})."""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import case, func, or_, select, update
from sqlalchemy.orm import Session, load_only

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.user import User
from app.schemas.finding import (
    FindingBulkStatusUpdateRequest,
    FindingBulkStatusUpdateResponse,
    FindingDetailResponse,
    FindingListResponse,
    FindingStatusUpdateRequest,
    FindingSummaryResponse,
)

router = APIRouter(prefix="/findings", tags=["findings"])

_SUMMARY_COLUMNS = (
    Finding.id,
    Finding.scan_id,
    Finding.aws_account_id,
    Finding.fingerprint,
    Finding.check_id,
    Finding.title,
    Finding.severity,
    Finding.status_code,
    Finding.is_muted,
    Finding.is_evaluable,
    Finding.workflow_status,
    Finding.service,
    Finding.region,
    Finding.resource_id,
    Finding.resource_name,
    Finding.created_at,
)


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@router.get("", response_model=FindingListResponse)
def list_findings(
    q: str | None = Query(default=None, max_length=200),
    scan_id: uuid.UUID | None = Query(default=None),
    aws_account_id: uuid.UUID | None = Query(default=None),
    severity: str | None = Query(default=None, max_length=32),
    status_code: str | None = Query(default=None, max_length=20),
    workflow_status: str | None = Query(default=None, max_length=20),
    service: str | None = Query(default=None, max_length=64),
    region: str | None = Query(default=None, max_length=64),
    sort: Literal["recent", "severity"] = Query(default="recent"),
    limit: int = Query(default=25, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingListResponse:
    """Search and filter findings owned by the authenticated user."""
    filters = [Scan.user_id == current_user.id]

    if scan_id is not None:
        filters.append(Finding.scan_id == scan_id)
    if aws_account_id is not None:
        filters.append(Finding.aws_account_id == aws_account_id)
    if severity is not None and severity.strip():
        filters.append(func.lower(Finding.severity) == severity.strip().lower())
    if status_code is not None and status_code.strip():
        normalized_status = status_code.strip().upper()
        if normalized_status == "MUTED":
            filters.append(or_(Finding.is_muted.is_(True), Finding.status_code == "MUTED"))
        else:
            filters.extend(
                [Finding.status_code == normalized_status, Finding.is_muted.is_(False)]
            )
    if workflow_status is not None and workflow_status.strip():
        filters.append(Finding.workflow_status == workflow_status.strip().lower())
    if service is not None and service.strip():
        filters.append(func.lower(Finding.service) == service.strip().lower())
    if region is not None and region.strip():
        filters.append(Finding.region == region.strip())

    if q is not None and q.strip():
        pattern = f"%{_escape_like(q.strip().lower())}%"
        filters.append(
            or_(
                func.lower(Finding.title).like(pattern, escape="\\"),
                func.lower(Finding.check_id).like(pattern, escape="\\"),
                func.lower(Finding.resource_id).like(pattern, escape="\\"),
                func.lower(func.coalesce(Finding.status_detail, "")).like(pattern, escape="\\"),
            )
        )

    total = int(
        db.scalar(
            select(func.count(Finding.id))
            .select_from(Finding)
            .join(Scan, Finding.scan_id == Scan.id)
            .where(*filters)
        )
        or 0
    )

    if sort == "severity":
        severity_rank = case(
            (func.lower(Finding.severity) == "critical", 0),
            (func.lower(Finding.severity) == "high", 1),
            (func.lower(Finding.severity) == "medium", 2),
            (func.lower(Finding.severity) == "low", 3),
            else_=4,
        )
        status_rank = case(
            (Finding.status_code == "FAIL", 0),
            (Finding.status_code == "MANUAL", 1),
            (Finding.status_code == "MUTED", 2),
            else_=3,
        )
        order_clauses = (severity_rank.asc(), status_rank.asc(), Finding.check_id.asc())
    else:
        order_clauses = (Finding.created_at.desc(), Finding.check_id.asc())

    rows = db.scalars(
        select(Finding)
        .options(load_only(*_SUMMARY_COLUMNS))
        .join(Scan, Finding.scan_id == Scan.id)
        .where(*filters)
        .order_by(*order_clauses)
        .offset(offset)
        .limit(limit)
    ).all()

    return FindingListResponse(
        items=[FindingSummaryResponse.model_validate(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.patch("/bulk", response_model=FindingBulkStatusUpdateResponse)
def bulk_update_finding_status(
    payload: FindingBulkStatusUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingBulkStatusUpdateResponse:
    """Update workflow status for up to 200 owned findings in a single database roundtrip."""
    unique_ids = list(dict.fromkeys(payload.finding_ids))
    owned_ids = list(
        db.scalars(
            select(Finding.id)
            .join(Scan, Finding.scan_id == Scan.id)
            .where(Finding.id.in_(unique_ids), Scan.user_id == current_user.id)
        ).all()
    )
    if not owned_ids:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No matching findings found for the current user.",
        )

    db.execute(
        update(Finding)
        .where(Finding.id.in_(owned_ids))
        .values(workflow_status=payload.workflow_status)
    )
    db.commit()
    return FindingBulkStatusUpdateResponse(
        updated_count=len(owned_ids),
        workflow_status=payload.workflow_status,
        finding_ids=owned_ids,
    )


@router.get("/{finding_id}", response_model=FindingDetailResponse)
def get_finding(
    finding_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingDetailResponse:
    """Fetch full details and remediation guidance for an owned finding."""
    finding = db.scalar(
        select(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .where(Finding.id == finding_id, Scan.user_id == current_user.id)
    )
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found.",
        )
    return FindingDetailResponse.model_validate(finding)


@router.patch("/{finding_id}", response_model=FindingDetailResponse)
def update_finding_status(
    finding_id: uuid.UUID,
    payload: FindingStatusUpdateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FindingDetailResponse:
    """Update workflow status (open, in_progress, resolved, accepted_risk) for an owned finding."""
    finding = db.scalar(
        select(Finding)
        .join(Scan, Finding.scan_id == Scan.id)
        .where(Finding.id == finding_id, Scan.user_id == current_user.id)
    )
    if finding is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found.",
        )

    finding.workflow_status = payload.workflow_status
    db.commit()
    db.refresh(finding)
    return FindingDetailResponse.model_validate(finding)
