"""Scan comparison service: categorizes findings into new, fixed, and still_open.

Rule enforcement:
- A failed or partial scan must NEVER mark anything as fixed.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.finding import Finding
from app.models.scan import Scan

_SEVERITY_RANK = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "informational": 4,
}


@dataclass(frozen=True)
class ProjectedComparisonFinding:
    """Lightweight projection avoiding large text/JSONB column loads during diffs."""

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


@dataclass(frozen=True)
class ComparisonResult:
    target_scan: Scan
    baseline_scan: Scan | None
    is_partial_or_failed: bool
    warning: str | None
    score_delta: float | None
    new_findings: list[ProjectedComparisonFinding]
    fixed_findings: list[ProjectedComparisonFinding]
    still_open_findings: list[ProjectedComparisonFinding]


def _sort_findings(items: list[ProjectedComparisonFinding]) -> list[ProjectedComparisonFinding]:
    return sorted(
        items,
        key=lambda item: (
            _SEVERITY_RANK.get(item.severity.lower(), 99),
            item.service,
            item.check_id,
            item.resource_id,
        ),
    )


def _compute_score_delta(target_scan: Scan, baseline_scan: Scan | None) -> float | None:
    if (
        baseline_scan is None
        or target_scan.score is None
        or baseline_scan.score is None
        or target_scan.status != "completed"
        or baseline_scan.status != "completed"
    ):
        return None
    return round(target_scan.score - baseline_scan.score, 2)


def is_partial_scan_relative_to(target_scan: Scan, baseline_scan: Scan) -> bool:
    """Return True if target_scan covers a narrower scope than baseline_scan."""
    t_scope: dict[str, Any] = target_scan.scan_scope if isinstance(target_scan.scan_scope, dict) else {}
    b_scope: dict[str, Any] = baseline_scan.scan_scope if isinstance(baseline_scan.scan_scope, dict) else {}

    for key in ("regions", "services", "checks"):
        t_vals = {str(v).lower() for v in (t_scope.get(key) or []) if str(v).strip()}
        b_vals = {str(v).lower() for v in (b_scope.get(key) or []) if str(v).strip()}

        if not b_vals and t_vals:
            return True
        if b_vals and t_vals and not b_vals.issubset(t_vals):
            return True

    if (t_scope.get("checks") or []) and not (b_scope.get("checks") or []):
        return True

    return False


def find_previous_completed_scan(db: Session, target_scan: Scan) -> Scan | None:
    """Find the most recent completed scan for the same AWS account prior to target_scan."""
    return db.scalar(
        select(Scan)
        .where(
            Scan.aws_account_id == target_scan.aws_account_id,
            Scan.user_id == target_scan.user_id,
            Scan.id != target_scan.id,
            Scan.status == "completed",
            Scan.created_at <= target_scan.created_at,
        )
        .order_by(Scan.created_at.desc(), Scan.completed_at.desc(), Scan.id.desc())
        .limit(1)
    )


def _failing_by_fingerprint(db: Session, scan_id: uuid.UUID) -> dict[str, ProjectedComparisonFinding]:
    rows = db.execute(
        select(
            Finding.id,
            Finding.fingerprint,
            Finding.check_id,
            Finding.title,
            Finding.severity,
            Finding.status_code,
            Finding.workflow_status,
            Finding.service,
            Finding.region,
            Finding.resource_id,
        ).where(
            Finding.scan_id == scan_id,
            Finding.status_code == "FAIL",
            Finding.is_muted.is_(False),
        )
    ).all()

    by_fp: dict[str, ProjectedComparisonFinding] = {}
    for row in rows:
        if row.fingerprint not in by_fp:
            by_fp[row.fingerprint] = ProjectedComparisonFinding(
                id=row.id,
                fingerprint=row.fingerprint,
                check_id=row.check_id,
                title=row.title,
                severity=row.severity,
                status_code=row.status_code,
                workflow_status=row.workflow_status,
                service=row.service,
                region=row.region,
                resource_id=row.resource_id,
            )
    return by_fp


def compare_scans(
    db: Session,
    *,
    target_scan: Scan,
    baseline_scan: Scan | None,
) -> ComparisonResult:
    """Compare target_scan against baseline_scan safely."""
    if target_scan.status != "completed":
        return ComparisonResult(
            target_scan=target_scan,
            baseline_scan=baseline_scan,
            is_partial_or_failed=True,
            warning=(
                f"Target scan status is '{target_scan.status}'. "
                "A failed or incomplete scan cannot mark any findings as fixed."
            ),
            score_delta=None,
            new_findings=[],
            fixed_findings=[],
            still_open_findings=[],
        )

    if baseline_scan is None:
        target_failing = _failing_by_fingerprint(db, target_scan.id)
        return ComparisonResult(
            target_scan=target_scan,
            baseline_scan=None,
            is_partial_or_failed=False,
            warning="No previous completed scan found for baseline comparison.",
            score_delta=None,
            new_findings=_sort_findings(list(target_failing.values())),
            fixed_findings=[],
            still_open_findings=[],
        )

    if baseline_scan.status != "completed":
        return ComparisonResult(
            target_scan=target_scan,
            baseline_scan=baseline_scan,
            is_partial_or_failed=True,
            warning=(
                f"Baseline scan status is '{baseline_scan.status}'. "
                "Cannot compare against a failed or incomplete baseline."
            ),
            score_delta=None,
            new_findings=[],
            fixed_findings=[],
            still_open_findings=[],
        )

    target_failing = _failing_by_fingerprint(db, target_scan.id)
    baseline_failing = _failing_by_fingerprint(db, baseline_scan.id)

    new_findings = _sort_findings(
        [finding for fp, finding in target_failing.items() if fp not in baseline_failing]
    )
    still_open_findings = _sort_findings(
        [finding for fp, finding in target_failing.items() if fp in baseline_failing]
    )

    is_partial = is_partial_scan_relative_to(target_scan, baseline_scan)
    if is_partial:
        return ComparisonResult(
            target_scan=target_scan,
            baseline_scan=baseline_scan,
            is_partial_or_failed=True,
            warning=(
                "Partial scan scope detected (target scan covers fewer regions, services, or checks "
                "than baseline). Out-of-scope or partial scans never mark findings as fixed."
            ),
            score_delta=None,
            new_findings=new_findings,
            fixed_findings=[],
            still_open_findings=still_open_findings,
        )

    fixed_findings = _sort_findings(
        [finding for fp, finding in baseline_failing.items() if fp not in target_failing]
    )
    return ComparisonResult(
        target_scan=target_scan,
        baseline_scan=baseline_scan,
        is_partial_or_failed=False,
        warning=None,
        score_delta=_compute_score_delta(target_scan, baseline_scan),
        new_findings=new_findings,
        fixed_findings=fixed_findings,
        still_open_findings=still_open_findings,
    )
