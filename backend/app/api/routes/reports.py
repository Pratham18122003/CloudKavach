"""Protected CSV and PDF report export routes (/api/reports, /api/reports/{id})."""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session, load_only

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.db.session import get_db
from app.models.aws_account import AWSAccount
from app.models.finding import Finding
from app.models.report import Report
from app.models.scan import Scan
from app.models.user import User
from app.schemas.report import ReportCreateRequest, ReportResponse
from app.services.report_generator import generate_csv_report, generate_pdf_report

router = APIRouter(prefix="/reports", tags=["reports"])

_REPORT_COLUMNS = (
    Finding.check_id,
    Finding.title,
    Finding.severity,
    Finding.status_code,
    Finding.is_muted,
    Finding.workflow_status,
    Finding.service,
    Finding.region,
    Finding.resource_id,
    Finding.status_detail,
    Finding.remediation_desc,
)


def _render_report_to_path(
    db: Session,
    *,
    scan: Scan,
    fmt: Literal["csv", "pdf"],
    output_path: Path,
) -> None:
    """Query scan findings and materialize the CSV or PDF file at output_path."""
    account = db.get(AWSAccount, scan.aws_account_id)
    findings_stmt = select(Finding).options(load_only(*_REPORT_COLUMNS)).where(
        Finding.scan_id == scan.id
    )
    if fmt == "pdf":
        # PDF reports summarize and tabulate non-muted failed findings only.
        findings_stmt = findings_stmt.where(
            Finding.status_code == "FAIL",
            Finding.is_muted.is_(False),
        )
    findings = db.scalars(
        findings_stmt.order_by(
            Finding.status_code.asc(), Finding.severity.asc(), Finding.check_id.asc()
        )
    ).all()

    if fmt == "csv":
        generate_csv_report(
            scan=scan,
            account=account,
            findings=list(findings),
            output_path=output_path,
        )
    else:
        generate_pdf_report(
            scan=scan,
            account=account,
            findings=list(findings),
            output_path=output_path,
        )


@router.get("", response_model=list[ReportResponse])
def list_reports(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ReportResponse]:
    """List audit reports owned by the authenticated user."""
    rows = db.scalars(
        select(Report)
        .where(Report.user_id == current_user.id)
        .order_by(Report.created_at.desc())
    ).all()
    return [ReportResponse.model_validate(r) for r in rows]


@router.post("", response_model=ReportResponse, status_code=status.HTTP_201_CREATED)
def create_report(
    payload: ReportCreateRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ReportResponse:
    """Generate a CSV or PDF audit report for an owned completed scan."""
    scan = db.scalar(
        select(Scan).where(Scan.id == payload.scan_id, Scan.user_id == current_user.id)
    )
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan not found.",
        )

    if scan.status != "completed":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot export report for scan in '{scan.status}' state; scan must be completed.",
        )

    report_id = uuid.uuid4()
    base_dir = Path(get_settings().reports_output_dir).resolve()
    user_dir = (base_dir / str(current_user.id)).resolve()
    if user_dir.parent != base_dir:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Invalid report output directory.",
        )

    output_path = (user_dir / f"{report_id}.{payload.format}").resolve()
    if output_path.parent != user_dir:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Invalid report file path.",
        )

    _render_report_to_path(
        db,
        scan=scan,
        fmt=payload.format,
        output_path=output_path,
    )

    report = Report(
        id=report_id,
        user_id=current_user.id,
        scan_id=scan.id,
        format=payload.format,
        file_path=str(output_path),
    )
    db.add(report)
    db.commit()
    db.refresh(report)
    return ReportResponse.model_validate(report)


@router.get("/{report_id}")
def download_report(
    report_id: uuid.UUID,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> FileResponse:
    """Download an owned report file with ownership, containment, and serverless regen."""
    report = db.scalar(
        select(Report).where(Report.id == report_id, Report.user_id == current_user.id)
    )
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report not found.",
        )

    base_dir = Path(get_settings().reports_output_dir).resolve()
    resolved_file = Path(report.file_path).resolve()
    if not resolved_file.is_relative_to(base_dir):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Report file is missing or inaccessible.",
        )

    if not resolved_file.is_file():
        scan = db.scalar(
            select(Scan).where(Scan.id == report.scan_id, Scan.user_id == current_user.id)
        )
        if scan is None or scan.status != "completed" or report.format not in {"csv", "pdf"}:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Report file is missing or inaccessible.",
            )
        fmt: Literal["csv", "pdf"] = "csv" if report.format == "csv" else "pdf"
        _render_report_to_path(db, scan=scan, fmt=fmt, output_path=resolved_file)

    media_type = "text/csv; charset=utf-8" if report.format == "csv" else "application/pdf"
    filename = f"cloudkavach-scan-{str(report.scan_id)[:8]}.{report.format}"
    return FileResponse(
        path=resolved_file,
        media_type=media_type,
        filename=filename,
        headers={"X-Content-Type-Options": "nosniff"},
    )
