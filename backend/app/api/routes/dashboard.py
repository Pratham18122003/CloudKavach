"""Dashboard aggregation route (/api/dashboard/summary)."""

from __future__ import annotations

import uuid
from collections import Counter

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

    scan_filters = [Scan.user_id == current_user.id]
    if aws_account_id is not None:
        scan_filters.append(Scan.aws_account_id == aws_account_id)

    total_scans = int(
        db.scalar(select(func.count(Scan.id)).where(*scan_filters)) or 0
    )
    recent_scans = db.scalars(
        select(Scan).where(*scan_filters).order_by(Scan.created_at.desc()).limit(10)
    ).all()

    target_scan: Scan | None = None
    if scan_id is not None:
        target_scan = db.scalar(
            select(Scan).where(Scan.id == scan_id, Scan.user_id == current_user.id)
        )
    if target_scan is None:
        target_scan = db.scalar(
            select(Scan)
            .where(*scan_filters, Scan.status == "completed")
            .order_by(Scan.completed_at.desc(), Scan.created_at.desc())
            .limit(1)
        )

    severity_counts = {sev: 0 for sev in _SEVERITY_ORDER}
    status_counts = {st: 0 for st in _STATUS_ORDER}
    service_counts: Counter[str] = Counter()
    services_seen: set[str] = set()
    regions_seen: set[str] = set()

    if target_scan is not None:
        # Single grouped scan query replaces five separate aggregations/distinct scans.
        grouped_rows = db.execute(
            select(
                Finding.status_code,
                Finding.is_muted,
                Finding.severity,
                Finding.service,
                Finding.region,
                func.count(Finding.id),
            )
            .where(Finding.scan_id == target_scan.id)
            .group_by(
                Finding.status_code,
                Finding.is_muted,
                Finding.severity,
                Finding.service,
                Finding.region,
            )
        ).all()

        for code, muted, sev, svc, reg, count in grouped_rows:
            cnt = int(count)
            effective = "MUTED" if muted else str(code).upper()
            status_counts[effective] = status_counts.get(effective, 0) + cnt

            svc_str = str(svc)
            reg_str = str(reg)
            services_seen.add(svc_str)
            regions_seen.add(reg_str)

            if not muted and str(code).upper() == "FAIL":
                sev_str = str(sev)
                severity_counts[sev_str] = severity_counts.get(sev_str, 0) + cnt
                service_counts[svc_str] += cnt

    service_buckets = [
        ChartBucket(name=svc, count=cnt)
        for svc, cnt in sorted(service_counts.items(), key=lambda pair: (-pair[1], pair[0]))[:8]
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
        available_services=sorted(services_seen),
        available_regions=sorted(regions_seen),
    )
