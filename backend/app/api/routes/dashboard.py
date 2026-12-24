"""Dashboard aggregation route (/api/dashboard/summary)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.models.aws_account import AWSAccount
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.user import User
from app.schemas.finding import ChartBucket, DashboardSummaryResponse
from app.schemas.scan import ScanResponse

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

_SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Informational")
_STATUS_ORDER = ("FAIL", "PASS", "MUTED", "MANUAL")


@router.get("/summary", response_model=DashboardSummaryResponse)
def get_dashboard_summary(
    aws_account_id: uuid.UUID | None = Query(default=None),
    scan_id: uuid.UUID | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DashboardSummaryResponse:
    """Return dashboard score, severity/service breakdown charts, and recent scans."""
    total_accounts = int(
        db.scalar(select(func.count(AWSAccount.id)).where(AWSAccount.user_id == current_user.id))
        or 0
    )

    scans_stmt = select(Scan).where(Scan.user_id == current_user.id)
    if aws_account_id is not None:
        scans_stmt = scans_stmt.where(Scan.aws_account_id == aws_account_id)

    total_scans = int(
        db.scalar(select(func.count()).select_from(scans_stmt.subquery())) or 0
    )
    recent_scans = db.scalars(
        scans_stmt.order_by(Scan.created_at.desc()).limit(10)
    ).all()

    target_scan: Scan | None = None
    if scan_id is not None:
        target_scan = db.scalar(
            select(Scan).where(Scan.id == scan_id, Scan.user_id == current_user.id)
        )
    if target_scan is None:
        completed_stmt = scans_stmt.where(Scan.status == "completed")
        target_scan = db.scalar(completed_stmt.order_by(Scan.completed_at.desc(), Scan.created_at.desc()).limit(1))

    severity_counts = {sev: 0 for sev in _SEVERITY_ORDER}
    status_counts = {st: 0 for st in _STATUS_ORDER}
    service_buckets: list[ChartBucket] = []
    available_services: list[str] = []
    available_regions: list[str] = []

    if target_scan is not None:
        outcome_rows = db.execute(
            select(Finding.status_code, Finding.is_muted, func.count(Finding.id))
            .where(Finding.scan_id == target_scan.id)
            .group_by(Finding.status_code, Finding.is_muted)
        ).all()
        for code, muted, count in outcome_rows:
            effective = "MUTED" if muted else str(code).upper()
            status_counts[effective] = status_counts.get(effective, 0) + int(count)

        sev_rows = db.execute(
            select(Finding.severity, func.count(Finding.id))
            .where(
                Finding.scan_id == target_scan.id,
                Finding.status_code == "FAIL",
                Finding.is_muted.is_(False),
            )
            .group_by(Finding.severity)
        ).all()
        for sev, count in sev_rows:
            if sev in severity_counts:
                severity_counts[sev] = int(count)
            else:
                severity_counts[sev] = int(count)

        svc_rows = db.execute(
            select(Finding.service, func.count(Finding.id))
            .where(
                Finding.scan_id == target_scan.id,
                Finding.status_code == "FAIL",
                Finding.is_muted.is_(False),
            )
            .group_by(Finding.service)
            .order_by(func.count(Finding.id).desc(), Finding.service.asc())
            .limit(8)
        ).all()
        service_buckets = [ChartBucket(name=str(svc), count=int(cnt)) for svc, cnt in svc_rows]

        available_services = [
            str(s)
            for s in db.scalars(
                select(Finding.service)
                .where(Finding.scan_id == target_scan.id)
                .distinct()
                .order_by(Finding.service.asc())
            ).all()
        ]
        available_regions = [
            str(r)
            for r in db.scalars(
                select(Finding.region)
                .where(Finding.scan_id == target_scan.id)
                .distinct()
                .order_by(Finding.region.asc())
            ).all()
        ]

    severity_breakdown = [
        ChartBucket(name=sev, count=severity_counts.get(sev, 0)) for sev in _SEVERITY_ORDER
    ]
    status_breakdown = [
        ChartBucket(name=st, count=status_counts.get(st, 0)) for st in _STATUS_ORDER
    ]

    return DashboardSummaryResponse(
        total_accounts=total_accounts,
        total_scans=total_scans,
        latest_scan=ScanResponse.model_validate(target_scan) if target_scan else None,
        security_score=target_scan.score if target_scan else None,
        total_findings=target_scan.total_findings if target_scan else 0,
        failed_findings=target_scan.failed_findings if target_scan else 0,
        severity_breakdown=severity_breakdown,
        status_breakdown=status_breakdown,
        service_breakdown=service_buckets,
        recent_scans=[ScanResponse.model_validate(scan) for scan in recent_scans],
        available_services=available_services,
        available_regions=available_regions,
    )
