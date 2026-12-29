"""Dashboard aggregation, sample telemetry, and demo workspace routes (/api/dashboard)."""

from __future__ import annotations

import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.db.session import get_db
from app.finops import FinOpsConfig, run_finops_scan
from app.models.aws_account import AWSAccount
from app.models.finding import Finding
from app.models.scan import Scan
from app.models.user import User
from app.parser import parse_ocsf_file
from app.schemas.finding import ChartBucket, DashboardSummaryResponse
from app.schemas.scan import ScanResponse
from app.services.scoring import compute_security_score

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

_SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Informational")
_STATUS_ORDER = ("FAIL", "PASS", "MUTED", "MANUAL")
_WORKFLOW_ORDER = ("open", "in_progress", "resolved", "accepted_risk")
_SCORE_WEIGHTS = {"Critical": 10, "High": 6, "Medium": 3, "Low": 1}
_SAMPLE_OCSF_PATH = Path(__file__).resolve().parents[3] / "tests" / "fixtures" / "sample_ocsf.json"


def _exit_code_meaning(code: int | None) -> str:
    if code is None:
        return "Pending execution"
    if code == 0:
        return "0 (all evaluated checks passed)"
    if code == 3:
        return "3 (healthy scan; failing checks recorded)"
    return f"{code} (runner exited with warnings/errors)"


def _compute_duration_seconds(scan: Scan | None) -> float | None:
    if scan is None or scan.started_at is None or scan.completed_at is None:
        return None
    start = (
        scan.started_at.replace(tzinfo=timezone.utc)
        if scan.started_at.tzinfo is None
        else scan.started_at
    )
    end = (
        scan.completed_at.replace(tzinfo=timezone.utc)
        if scan.completed_at.tzinfo is None
        else scan.completed_at
    )
    return round(max(0.0, (end - start).total_seconds()), 1)


def _extract_finops_summary(
    target_scan: Scan | None, recent_scans: list[Scan]
) -> dict[str, Any] | None:
    candidates: list[Scan] = []
    if target_scan is not None:
        candidates.append(target_scan)
    for item in recent_scans:
        if target_scan is None or item.id != target_scan.id:
            candidates.append(item)

    for candidate in candidates:
        raw = candidate.finops_report if isinstance(candidate.finops_report, dict) else None
        if raw and isinstance(raw.get("summary"), dict):
            return {
                **raw["summary"],
                "mode": raw.get("mode", "mock"),
                "regions_scanned": raw.get("regions_scanned", []),
                "scan_id": str(candidate.id),
            }
    return None


def _build_live_dashboard_summary(
    db: Session,
    *,
    user_id: uuid.UUID,
    aws_account_id: uuid.UUID | None = None,
    scan_id: uuid.UUID | None = None,
) -> DashboardSummaryResponse:
    total_accounts = int(
        db.scalar(select(func.count(AWSAccount.id)).where(AWSAccount.user_id == user_id)) or 0
    )

    scan_filters = [Scan.user_id == user_id]
    if aws_account_id is not None:
        scan_filters.append(Scan.aws_account_id == aws_account_id)

    total_scans = int(db.scalar(select(func.count(Scan.id)).where(*scan_filters)) or 0)
    recent_scans = list(
        db.scalars(select(Scan).where(*scan_filters).order_by(Scan.created_at.desc()).limit(10)).all()
    )

    target_scan: Scan | None = None
    if scan_id is not None:
        target_scan = next((s for s in recent_scans if s.id == scan_id), None)
        if target_scan is None:
            target_scan = db.scalar(select(Scan).where(Scan.id == scan_id, Scan.user_id == user_id))
    if target_scan is None:
        target_scan = next((s for s in recent_scans if s.status == "completed"), None)
        if target_scan is None and total_scans > len(recent_scans):
            target_scan = db.scalar(
                select(Scan)
                .where(*scan_filters, Scan.status == "completed")
                .order_by(Scan.completed_at.desc(), Scan.created_at.desc())
                .limit(1)
            )

    severity_counts = {sev: 0 for sev in _SEVERITY_ORDER}
    status_counts = {st: 0 for st in _STATUS_ORDER}
    workflow_counts = {wf: 0 for wf in _WORKFLOW_ORDER}
    service_counts: Counter[str] = Counter()
    region_counts: Counter[str] = Counter()
    compliance_counts: Counter[str] = Counter()
    services_seen: set[str] = set()
    regions_seen: set[str] = set()

    if target_scan is not None:
        grouped_rows = db.execute(
            select(
                Finding.status_code,
                Finding.is_muted,
                Finding.severity,
                Finding.service,
                Finding.region,
                Finding.workflow_status,
                func.count(Finding.id),
            )
            .where(Finding.scan_id == target_scan.id)
            .group_by(
                Finding.status_code,
                Finding.is_muted,
                Finding.severity,
                Finding.service,
                Finding.region,
                Finding.workflow_status,
            )
        ).all()

        for code, muted, sev, svc, reg, wf_status, count in grouped_rows:
            cnt = int(count)
            effective = "MUTED" if muted else str(code).upper()
            status_counts[effective] = status_counts.get(effective, 0) + cnt

            svc_str = str(svc)
            reg_str = str(reg)
            services_seen.add(svc_str)
            regions_seen.add(reg_str)

            if not muted and str(code).upper() == "FAIL":
                sev_str = str(sev)
                wf_str = str(wf_status)
                severity_counts[sev_str] = severity_counts.get(sev_str, 0) + cnt
                workflow_counts[wf_str] = workflow_counts.get(wf_str, 0) + cnt
                service_counts[svc_str] += cnt
                region_counts[reg_str] += cnt

        compliance_rows = db.scalars(
            select(Finding.compliance).where(
                Finding.scan_id == target_scan.id,
                Finding.status_code == "FAIL",
                Finding.is_muted.is_(False),
            )
        ).all()
        for comp_map in compliance_rows:
            if isinstance(comp_map, dict):
                for framework, controls in comp_map.items():
                    if controls:
                        compliance_counts[str(framework)] += 1

    service_buckets = [
        ChartBucket(name=svc, count=cnt)
        for svc, cnt in sorted(service_counts.items(), key=lambda pair: (-pair[1], pair[0]))[:8]
    ]
    region_buckets = [
        ChartBucket(name=reg, count=cnt)
        for reg, cnt in sorted(region_counts.items(), key=lambda pair: (-pair[1], pair[0]))[:8]
    ]
    compliance_buckets = [
        ChartBucket(name=fw, count=cnt)
        for fw, cnt in sorted(compliance_counts.items(), key=lambda pair: (-pair[1], pair[0]))[:6]
    ]
    severity_breakdown = [
        ChartBucket(name=sev, count=severity_counts.get(sev, 0)) for sev in _SEVERITY_ORDER
    ]
    status_breakdown = [
        ChartBucket(name=st, count=status_counts.get(st, 0)) for st in _STATUS_ORDER
    ]
    workflow_breakdown = [
        ChartBucket(name=wf, count=workflow_counts.get(wf, 0)) for wf in _WORKFLOW_ORDER
    ]

    finops_summary = _extract_finops_summary(target_scan, recent_scans)
    target_scope = (
        target_scan.scan_scope
        if target_scan is not None and isinstance(target_scan.scan_scope, dict)
        else {}
    )
    scan_metadata = {
        "is_sample_preview": False,
        "duration_seconds": _compute_duration_seconds(target_scan),
        "exit_code_meaning": _exit_code_meaning(
            target_scan.prowler_exit_code if target_scan else None
        ),
        "score_weights": _SCORE_WEIGHTS,
        "evaluated_weight_total": (
            (target_scan.passed_weight + target_scan.failed_weight) if target_scan else 0
        ),
        "custom_checks_enabled": bool(target_scope.get("include_custom_checks", True)),
        "finops_mode": str(target_scope.get("finops_mode") or "off"),
        "services_count": len(services_seen),
        "regions_count": len(regions_seen),
    }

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
        region_breakdown=region_buckets,
        workflow_breakdown=workflow_breakdown,
        compliance_breakdown=compliance_buckets,
        finops_summary=finops_summary,
        scan_metadata=scan_metadata,
        recent_scans=[ScanResponse.model_validate(scan) for scan in recent_scans],
        available_services=sorted(services_seen),
        available_regions=sorted(regions_seen),
    )


@router.get("/summary", response_model=DashboardSummaryResponse)
def get_dashboard_summary(
    aws_account_id: uuid.UUID | None = Query(default=None),
    scan_id: uuid.UUID | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DashboardSummaryResponse:
    """Return dashboard score, charts, FinOps summary, scan metadata, and recent scans."""
    return _build_live_dashboard_summary(
        db,
        user_id=current_user.id,
        aws_account_id=aws_account_id,
        scan_id=scan_id,
    )


@router.get("/sample", response_model=DashboardSummaryResponse)
def get_sample_dashboard_summary(
    _current_user: User = Depends(get_current_user),
) -> DashboardSummaryResponse:
    """Return a sanitized offline sample Dashboard + FinOps summary (not live AWS data)."""
    now = datetime.now(timezone.utc)
    finops_result = run_finops_scan(
        mode="mock",
        config=FinOpsConfig(regions=["us-east-1", "us-west-2", "ap-south-1"]),
    )
    sample_id = uuid.UUID("30000003-0000-4000-8000-000000000003")
    sample_acct_id = uuid.UUID("00000000-0000-4000-8000-0000000000aa")

    recent_runs = [
        ScanResponse(
            id=sample_id,
            aws_account_id=sample_acct_id,
            status="completed",
            scan_scope={
                "regions": ["us-east-1", "us-west-2", "ap-south-1"],
                "include_custom_checks": True,
                "include_finops": True,
                "finops_mode": "mock",
            },
            finops_report=finops_result.model_dump(mode="json"),
            prowler_exit_code=3,
            score=84.6,
            passed_weight=132,
            failed_weight=24,
            total_findings=34,
            failed_findings=7,
            error_message=None,
            started_at=now - timedelta(minutes=3),
            completed_at=now - timedelta(seconds=42),
            created_at=now - timedelta(minutes=3),
        ),
        ScanResponse(
            id=uuid.UUID("20000002-0000-4000-8000-000000000002"),
            aws_account_id=sample_acct_id,
            status="completed",
            scan_scope={"include_custom_checks": True, "finops_mode": "mock"},
            finops_report=None,
            prowler_exit_code=3,
            score=78.9,
            passed_weight=120,
            failed_weight=32,
            total_findings=34,
            failed_findings=9,
            error_message=None,
            started_at=now - timedelta(days=1, minutes=3),
            completed_at=now - timedelta(days=1),
            created_at=now - timedelta(days=1, minutes=3),
        ),
        ScanResponse(
            id=uuid.UUID("10000001-0000-4000-8000-000000000001"),
            aws_account_id=sample_acct_id,
            status="completed",
            scan_scope={"include_custom_checks": True, "finops_mode": "mock"},
            finops_report=None,
            prowler_exit_code=3,
            score=71.4,
            passed_weight=100,
            failed_weight=40,
            total_findings=32,
            failed_findings=11,
            error_message=None,
            started_at=now - timedelta(days=3, minutes=4),
            completed_at=now - timedelta(days=3),
            created_at=now - timedelta(days=3, minutes=4),
        ),
    ]

    return DashboardSummaryResponse(
        total_accounts=1,
        total_scans=3,
        latest_scan=recent_runs[0],
        security_score=84.6,
        total_findings=34,
        failed_findings=7,
        severity_breakdown=[
            ChartBucket(name="Critical", count=1),
            ChartBucket(name="High", count=2),
            ChartBucket(name="Medium", count=3),
            ChartBucket(name="Low", count=1),
            ChartBucket(name="Informational", count=0),
        ],
        status_breakdown=[
            ChartBucket(name="FAIL", count=7),
            ChartBucket(name="PASS", count=22),
            ChartBucket(name="MUTED", count=3),
            ChartBucket(name="MANUAL", count=2),
        ],
        service_breakdown=[
            ChartBucket(name="s3", count=2),
            ChartBucket(name="iam", count=2),
            ChartBucket(name="sqs", count=1),
            ChartBucket(name="ec2", count=1),
            ChartBucket(name="cloudtrail", count=1),
        ],
        region_breakdown=[
            ChartBucket(name="us-east-1", count=4),
            ChartBucket(name="us-west-2", count=2),
            ChartBucket(name="ap-south-1", count=1),
        ],
        workflow_breakdown=[
            ChartBucket(name="open", count=4),
            ChartBucket(name="in_progress", count=2),
            ChartBucket(name="accepted_risk", count=1),
            ChartBucket(name="resolved", count=0),
        ],
        compliance_breakdown=[
            ChartBucket(name="CIS-AWS-2.0", count=5),
            ChartBucket(name="NIST-800-53", count=4),
            ChartBucket(name="PCI-DSS-3.2.1", count=3),
            ChartBucket(name="SOC2", count=3),
        ],
        finops_summary={
            **finops_result.summary.model_dump(mode="json"),
            "mode": "mock",
            "regions_scanned": finops_result.regions_scanned,
        },
        scan_metadata={
            "is_sample_preview": True,
            "duration_seconds": 138.0,
            "exit_code_meaning": _exit_code_meaning(3),
            "score_weights": _SCORE_WEIGHTS,
            "evaluated_weight_total": 156,
            "custom_checks_enabled": True,
            "finops_mode": "mock",
            "services_count": 5,
            "regions_count": 3,
        },
        recent_scans=recent_runs,
        available_services=["cloudtrail", "ec2", "iam", "s3", "sqs"],
        available_regions=["ap-south-1", "us-east-1", "us-west-2"],
    )


@router.post(
    "/sample-workspace",
    response_model=DashboardSummaryResponse,
    status_code=status.HTTP_201_CREATED,
)
def seed_sample_audit_workspace(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> DashboardSummaryResponse:
    """Populate a clearly-labeled offline sample account + 2 scans from sanitized OCSF & FinOps fixtures."""
    existing_sample_account = db.scalar(
        select(AWSAccount).where(
            AWSAccount.user_id == current_user.id,
            AWSAccount.profile_name == "sample-fixture-readonly",
        )
    )
    if existing_sample_account is not None:
        existing_scan = db.scalar(
            select(Scan)
            .where(
                Scan.aws_account_id == existing_sample_account.id,
                Scan.status == "completed",
            )
            .limit(1)
        )
        if existing_scan is not None:
            return _build_live_dashboard_summary(
                db, user_id=current_user.id, aws_account_id=existing_sample_account.id
            )

    now = datetime.now(timezone.utc)
    account = existing_sample_account or AWSAccount(
        user_id=current_user.id,
        label="[SAMPLE FIXTURE] Sandbox Audit (Not Live AWS)",
        auth_type="profile",
        profile_name="sample-fixture-readonly",
        aws_account_id="111122223333",
        default_region="us-east-1",
        last_validated_at=now,
    )
    if existing_sample_account is None:
        db.add(account)
        db.flush()

    finops_result = run_finops_scan(
        mode="mock",
        config=FinOpsConfig(regions=["us-east-1", "us-west-2", "ap-south-1"]),
    )

    if _SAMPLE_OCSF_PATH.is_file():
        parsed_items = parse_ocsf_file(_SAMPLE_OCSF_PATH).findings
    else:
        parsed_items = []

    baseline_scan = Scan(
        user_id=current_user.id,
        aws_account_id=account.id,
        status="completed",
        scan_scope={
            "regions": ["us-east-1", "us-west-2"],
            "include_custom_checks": True,
            "include_finops": False,
            "finops_mode": "off",
            "is_sample_fixture": True,
        },
        prowler_exit_code=3,
        score=57.9,
        passed_weight=11,
        failed_weight=8,
        total_findings=4,
        failed_findings=3,
        started_at=now - timedelta(days=2, seconds=95),
        completed_at=now - timedelta(days=2),
        created_at=now - timedelta(days=2, seconds=95),
    )
    db.add(baseline_scan)
    db.flush()

    baseline_rows: list[Finding] = [
        Finding(
            scan_id=baseline_scan.id,
            aws_account_id=account.id,
            fingerprint="sample-fp-fixed-iam-baseline",
            check_id="iam_user_mfa_enabled_console_access",
            finding_uid="sample-uid-iam-mfa-baseline",
            title="[SAMPLE] Ensure MFA is enabled for all IAM users with console password",
            description="Sample fixture baseline finding demonstrating fixed remediation between scans.",
            severity="High",
            status_code="FAIL",
            is_muted=False,
            is_evaluable=True,
            workflow_status="resolved",
            status_detail="IAM user ci-deploy-legacy lacked virtual MFA device (remediated in latest scan).",
            risk_details="Single-factor console authentication increases credential stuffing risk.",
            remediation_desc="Enforce hardware or virtual MFA for all human console principals.",
            remediation_references=["https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_mfa.html"],
            service="iam",
            region="us-east-1",
            resource_id="arn:aws:iam::111122223333:user/ci-deploy-legacy",
            resource_name="ci-deploy-legacy",
            resource_type="AwsIamUser",
            compliance={"CIS-AWS-2.0": ["1.10"], "SOC2": ["CC6.1"]},
            first_seen_at=now - timedelta(days=2),
            last_seen_at=now - timedelta(days=2),
        )
    ]

    for idx, item in enumerate(parsed_items[:3]):
        baseline_rows.append(
            Finding(
                scan_id=baseline_scan.id,
                aws_account_id=account.id,
                fingerprint=item.fingerprint,
                check_id=item.check_id,
                finding_uid=f"{item.finding_uid}-baseline",
                title=item.title,
                description=item.description,
                severity=item.severity,
                status_code=item.status_code,
                is_muted=item.is_muted,
                is_evaluable=item.is_evaluable,
                workflow_status="open",
                status_detail=item.status_detail,
                risk_details=item.risk_details,
                remediation_desc=item.remediation_desc,
                remediation_references=item.remediation_references,
                service=item.service,
                region=item.region,
                resource_id=item.resource_id,
                resource_name=item.resource_name,
                resource_type=item.resource_type,
                compliance=item.compliance or {"CIS-AWS-2.0": [f"2.{idx + 1}"]},
                first_seen_at=now - timedelta(days=2),
                last_seen_at=now - timedelta(days=2),
            )
        )
    baseline_score = compute_security_score(baseline_rows)
    baseline_failed = sum(1 for row in baseline_rows if row.status_code == "FAIL" and not row.is_muted)
    baseline_scan.score = baseline_score.score
    baseline_scan.passed_weight = baseline_score.passed_weight
    baseline_scan.failed_weight = baseline_score.failed_weight
    baseline_scan.total_findings = len(baseline_rows)
    baseline_scan.failed_findings = baseline_failed
    baseline_scan.prowler_exit_code = 3 if baseline_failed > 0 else 0
    db.add_all(baseline_rows)

    latest_scan = Scan(
        user_id=current_user.id,
        aws_account_id=account.id,
        status="completed",
        scan_scope={
            "regions": ["us-east-1", "us-west-2", "ap-south-1"],
            "include_custom_checks": True,
            "include_finops": True,
            "finops_mode": "mock",
            "is_sample_fixture": True,
        },
        finops_report=finops_result.model_dump(mode="json"),
        prowler_exit_code=3,
        score=0.0,
        passed_weight=0,
        failed_weight=0,
        total_findings=0,
        failed_findings=0,
        started_at=now - timedelta(seconds=84),
        completed_at=now,
        created_at=now - timedelta(seconds=84),
    )
    db.add(latest_scan)
    db.flush()

    latest_rows: list[Finding] = []
    for idx, item in enumerate(parsed_items):
        wf = "in_progress" if idx == 1 else "open"
        latest_rows.append(
            Finding(
                scan_id=latest_scan.id,
                aws_account_id=account.id,
                fingerprint=item.fingerprint,
                check_id=item.check_id,
                finding_uid=item.finding_uid,
                title=item.title,
                description=item.description,
                severity=item.severity,
                status_code=item.status_code,
                is_muted=item.is_muted,
                is_evaluable=item.is_evaluable,
                workflow_status=wf,
                status_detail=item.status_detail,
                risk_details=item.risk_details,
                remediation_desc=item.remediation_desc,
                remediation_references=item.remediation_references,
                service=item.service,
                region=item.region,
                resource_id=item.resource_id,
                resource_name=item.resource_name,
                resource_type=item.resource_type,
                compliance=item.compliance or {"CIS-AWS-2.0": [f"3.{idx + 1}"], "NIST-800-53": ["SC-7"]},
                first_seen_at=now - timedelta(days=2) if idx < 3 else now,
                last_seen_at=now,
            )
        )

    # Include one custom CloudKavach SQS check failure so new-regression diff & custom checks show up
    latest_rows.append(
        Finding(
            scan_id=latest_scan.id,
            aws_account_id=account.id,
            fingerprint="sample-fp-sqs-https-new",
            check_id="sqs_queue_policy_https_enforced",
            finding_uid="sample-uid-sqs-https-01",
            title="[SAMPLE] Ensure SQS queue policies enforce HTTPS (aws:SecureTransport)",
            description="Custom CloudKavach Prowler check validating TLS enforcement on SQS resource policies.",
            severity="High",
            status_code="FAIL",
            is_muted=False,
            is_evaluable=True,
            workflow_status="open",
            status_detail="SQS queue billing-events-dlq allows non-TLS requests without Deny SecureTransport=false.",
            risk_details="Unencrypted queue requests risk plaintext message metadata interception.",
            remediation_desc="Attach a queue policy statement denying actions when aws:SecureTransport is false.",
            remediation_references=["https://docs.aws.amazon.com/AWSSimpleQueueService/latest/SQSDeveloperGuide/sqs-security-best-practices.html"],
            service="sqs",
            region="us-west-2",
            resource_id="arn:aws:sqs:us-west-2:111122223333:billing-events-dlq",
            resource_name="billing-events-dlq",
            resource_type="AwsSqsQueue",
            compliance={"CIS-AWS-2.0": ["2.1"], "PCI-DSS-3.2.1": ["4.1"]},
            first_seen_at=now,
            last_seen_at=now,
        )
    )
    latest_score = compute_security_score(latest_rows)
    latest_failed = sum(1 for row in latest_rows if row.status_code == "FAIL" and not row.is_muted)
    latest_scan.score = latest_score.score
    latest_scan.passed_weight = latest_score.passed_weight
    latest_scan.failed_weight = latest_score.failed_weight
    latest_scan.total_findings = len(latest_rows)
    latest_scan.failed_findings = latest_failed
    latest_scan.prowler_exit_code = 3 if latest_failed > 0 else 0
    db.add_all(latest_rows)
    db.commit()

    return _build_live_dashboard_summary(db, user_id=current_user.id, scan_id=latest_scan.id)
