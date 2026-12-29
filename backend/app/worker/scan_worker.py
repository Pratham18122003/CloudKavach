"""Separate scan worker process that claims queued scans and runs Prowler.

Run standalone with:
    python -m app.worker.scan_worker
"""

from __future__ import annotations

import logging
import signal
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.db.session import SessionLocal
from app.finops import FinOpsConfig, run_finops_scan
from app.models.aws_account import AWSAccount
from app.models.finding import Finding
from app.models.scan import Scan
from app.services.alerts import build_slack_alert_payload, dispatch_webhook_alert
from app.services.prowler_runner import ProwlerExecutionError, ProwlerRunResult, run_prowler_scan
from app.services.scan_compare import find_previous_completed_scan
from app.services.scoring import compute_security_score

logger = logging.getLogger("cloudguard.worker")
RunnerFn = Callable[..., ProwlerRunResult]


def recover_stale_scans(db: Session, *, max_age_seconds: int | None = None) -> int:
    """Mark abandoned 'running' scans as failed so accounts do not stay locked forever."""
    timeout_budget = max_age_seconds or (get_settings().prowler_timeout_seconds + 120)
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(seconds=timeout_budget)

    result = db.execute(
        update(Scan)
        .where(
            Scan.status == "running",
            Scan.started_at.is_not(None),
            Scan.started_at < cutoff,
        )
        .values(
            status="failed",
            error_message="Scan marked failed after exceeding worker execution timeout.",
            completed_at=now,
        )
    )
    db.commit()
    return int(result.rowcount or 0)


def claim_next_queued_scan(db: Session) -> uuid.UUID | None:
    """Atomically claim the oldest queued scan so concurrent workers never duplicate work."""
    candidate_id = db.scalar(
        select(Scan.id).where(Scan.status == "queued").order_by(Scan.created_at.asc()).limit(1)
    )
    if candidate_id is None:
        return None

    now = datetime.now(timezone.utc)
    result = db.execute(
        update(Scan)
        .where(Scan.id == candidate_id, Scan.status == "queued")
        .values(status="running", started_at=now)
    )
    db.commit()
    if result.rowcount != 1:
        return None
    return candidate_id


_FINGERPRINT_BATCH_SIZE = 500
_INSERT_CHUNK_SIZE = 1000


def _load_prior_finding_state(
    db: Session, *, aws_account_id: uuid.UUID, fingerprints: list[str]
) -> dict[str, tuple[str, datetime]]:
    """Return latest (workflow_status, earliest first_seen_at) per fingerprint in safe batches."""
    if not fingerprints:
        return {}

    state: dict[str, tuple[str, datetime]] = {}
    for offset in range(0, len(fingerprints), _FINGERPRINT_BATCH_SIZE):
        batch = fingerprints[offset : offset + _FINGERPRINT_BATCH_SIZE]
        prior_rows = db.execute(
            select(Finding.fingerprint, Finding.workflow_status, Finding.first_seen_at)
            .join(Scan, Finding.scan_id == Scan.id)
            .where(
                Finding.aws_account_id == aws_account_id,
                Scan.status == "completed",
                Finding.fingerprint.in_(batch),
            )
            .order_by(Finding.created_at.desc(), Scan.completed_at.desc(), Finding.id.desc())
        ).all()

        for fp, wf_status, first_seen in prior_rows:
            if fp not in state:
                state[fp] = (wf_status, first_seen)
            else:
                existing_status, existing_first_seen = state[fp]
                if first_seen < existing_first_seen:
                    state[fp] = (existing_status, first_seen)
    return state


def process_scan(
    db: Session,
    scan_id: uuid.UUID,
    *,
    runner: RunnerFn = run_prowler_scan,
) -> Scan:
    """Execute a claimed scan via Prowler, parse OCSF output, score, and persist findings."""
    start_clock = time.monotonic()
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise ValueError(f"Scan {scan_id} does not exist.")

    account = db.get(AWSAccount, scan.aws_account_id)
    if account is None:
        scan.status = "failed"
        scan.error_message = "Target AWS account record was removed before execution."
        scan.completed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(scan)
        return scan

    if scan.status == "queued":
        scan.status = "running"
        scan.started_at = datetime.now(timezone.utc)
        db.commit()

    scope = scan.scan_scope if isinstance(scan.scan_scope, dict) else {}
    regions = list(scope.get("regions") or [])
    if not regions and account.default_region:
        regions = [account.default_region]

    checks_folder: Path | None = None
    if scope.get("include_custom_checks", True):
        candidate_checks_dir = Path(get_settings().prowler_custom_checks_dir).resolve()
        if candidate_checks_dir.is_dir():
            checks_folder = candidate_checks_dir

    try:
        run_result = runner(
            scan_id=scan.id,
            auth_type=account.auth_type,
            profile_name=account.profile_name,
            role_arn=account.role_arn,
            external_id=account.external_id,
            regions=regions,
            services=list(scope.get("services") or []),
            checks=list(scope.get("checks") or []),
            checks_folder=checks_folder,
        )
    except ProwlerExecutionError as exc:
        scan.status = "failed"
        scan.error_message = str(exc)[:2000]
        scan.completed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(scan)
        return scan
    except Exception as exc:  # noqa: BLE001 - worker must never leave scan stuck in 'running'
        db.rollback()
        scan = db.get(Scan, scan_id)
        if scan is not None:
            scan.status = "failed"
            scan.error_message = f"Unexpected worker error: {exc.__class__.__name__}"
            scan.completed_at = datetime.now(timezone.utc)
            db.commit()
            db.refresh(scan)
        raise

    now = datetime.now(timezone.utc)
    parsed = run_result.parsed

    if not account.aws_account_id and parsed.account_ids:
        discovered_id = parsed.account_ids[0].strip()
        if len(discovered_id) == 12 and discovered_id.isdigit():
            account.aws_account_id = discovered_id

    prior_state = _load_prior_finding_state(
        db,
        aws_account_id=account.id,
        fingerprints=list({item.fingerprint for item in parsed.findings}),
    )

    failed_count = 0
    finding_rows: list[Finding] = []
    for item in parsed.findings:
        is_failing = item.status_code == "FAIL" and not item.is_muted
        if is_failing:
            failed_count += 1

        seen_at = item.created_at or now
        prior = prior_state.get(item.fingerprint)
        if prior is not None:
            prev_status, first_seen_at = prior
            # Reopen resolved findings automatically if they fail again in a new scan.
            workflow_status = "open" if (prev_status == "resolved" and is_failing) else prev_status
        else:
            first_seen_at = seen_at
            workflow_status = "open"

        finding_rows.append(
            Finding(
                scan_id=scan.id,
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
                workflow_status=workflow_status,
                status_detail=item.status_detail,
                risk_details=item.risk_details,
                remediation_desc=item.remediation_desc,
                remediation_references=item.remediation_references,
                service=item.service,
                region=item.region,
                resource_id=item.resource_id,
                resource_name=item.resource_name,
                resource_type=item.resource_type,
                compliance=item.compliance,
                first_seen_at=first_seen_at,
                last_seen_at=seen_at,
            )
        )

    if finding_rows:
        for idx in range(0, len(finding_rows), _INSERT_CHUNK_SIZE):
            db.add_all(finding_rows[idx : idx + _INSERT_CHUNK_SIZE])
            db.flush()

    score_breakdown = compute_security_score(parsed.findings)
    scan.score = score_breakdown.score
    scan.passed_weight = score_breakdown.passed_weight
    scan.failed_weight = score_breakdown.failed_weight
    scan.prowler_exit_code = run_result.exit_code
    scan.output_path = str(run_result.output_file)
    scan.total_findings = parsed.total_records
    scan.failed_findings = failed_count
    scan.status = "completed"
    scan.completed_at = now

    settings = get_settings()
    finops_mode = str(scope.get("finops_mode") or ("mock" if scope.get("include_finops") else "off"))
    waste_savings_usd = 0.0
    if finops_mode in {"mock", "aws"}:
        finops_cfg = FinOpsConfig(
            snapshot_stale_days=settings.finops_snapshot_stale_days,
            ec2_idle_cpu_threshold=settings.finops_ec2_idle_cpu_threshold,
            ec2_lookback_days=settings.finops_ec2_lookback_days,
            required_tags=settings.finops_required_tags,
            regions=regions or ["us-east-1"],
        )
        finops_res = run_finops_scan(
            mode="aws" if finops_mode == "aws" else "mock",
            config=finops_cfg,
            auth_type=account.auth_type,
            profile_name=account.profile_name,
            role_arn=account.role_arn,
            external_id=account.external_id,
        )
        scan.finops_report = finops_res.model_dump(mode="json")
        waste_savings_usd = finops_res.summary.estimated_monthly_savings_usd

    db.commit()
    db.refresh(scan)

    if settings.alert_enabled:
        prev_scan = find_previous_completed_scan(db, scan)
        crit_high = sum(
            1
            for item in parsed.findings
            if item.status_code == "FAIL"
            and not item.is_muted
            and str(item.severity).lower() in {"critical", "high"}
        )
        alert_summary = build_slack_alert_payload(
            scan_id=str(scan.id),
            account_label=account.label,
            security_score=scan.score,
            previous_score=prev_scan.score if prev_scan else None,
            critical_high_count=crit_high,
            waste_savings_usd=waste_savings_usd,
            high_severity_threshold=settings.alert_high_severity_threshold,
            waste_threshold_usd=settings.alert_waste_threshold_usd,
            alert_on_regression=settings.alert_on_score_drop,
        )
        dispatch_webhook_alert(
            webhook_url=settings.alert_webhook_url,
            summary=alert_summary,
            enabled=settings.alert_enabled,
        )

    elapsed_ms = int((time.monotonic() - start_clock) * 1000)
    logger.info(
        "Scan %s completed in %dms (findings=%d, failed=%d, score=%s)",
        scan.id,
        elapsed_ms,
        scan.total_findings,
        scan.failed_findings,
        scan.score,
    )
    return scan


def run_once(
    *,
    session_factory: sessionmaker[Session] = SessionLocal,
    runner: RunnerFn = run_prowler_scan,
) -> uuid.UUID | None:
    """Claim and process at most one queued scan. Returns the scan ID if one ran."""
    with session_factory() as db:
        scan_id = claim_next_queued_scan(db)
        if scan_id is None:
            return None
        process_scan(db, scan_id, runner=runner)
        return scan_id


def run_worker_loop(
    *,
    poll_interval_seconds: float = 2.0,
    session_factory: sessionmaker[Session] = SessionLocal,
    runner: RunnerFn = run_prowler_scan,
) -> None:
    """Poll PostgreSQL for queued scans and execute them in a separate worker process."""
    stop_requested = False

    def _handle_stop(_signum: int, _frame: object) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, _handle_stop)
    signal.signal(signal.SIGTERM, _handle_stop)

    with session_factory() as db:
        recovered = recover_stale_scans(db)
        if recovered:
            logger.warning("Recovered %d stale running scan(s) on worker startup.", recovered)

    logger.info("CloudKavach scan worker started.")
    while not stop_requested:
        try:
            processed_id = run_once(session_factory=session_factory, runner=runner)
        except Exception:  # noqa: BLE001
            logger.exception("Error processing queued scan.")
            processed_id = None

        if processed_id is None:
            deadline = time.monotonic() + poll_interval_seconds
            while not stop_requested and time.monotonic() < deadline:
                time.sleep(min(0.25, max(0.0, deadline - time.monotonic())))

    logger.info("CloudKavach scan worker stopped.")


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    run_worker_loop()
