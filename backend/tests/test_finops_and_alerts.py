"""Unit tests for FinOps waste detection, report integration, alert redaction, and drift checks."""

from __future__ import annotations

import csv
import io
import json
import sys
import uuid
from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic import command
from alembic.config import Config
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings
from app.db.session import enable_sqlite_foreign_keys, get_db
from app.finops import FinOpsConfig, FinOpsScanner, run_finops_scan
from app.main import create_app
from app.parser import parse_ocsf_text
from app.services.alerts import (
    build_slack_alert_payload,
    dispatch_webhook_alert,
    redact_secrets,
    redact_webhook_url,
)
from app.services.prowler_runner import ProwlerRunResult
from app.worker.scan_worker import run_once

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.check_drift import run_drift_check  # noqa: E402


def _make_alembic_config(db_url: str) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    cfg.attributes["skip_settings_url"] = True
    return cfg


@pytest.fixture()
def db_factory(tmp_path: Path) -> Generator[sessionmaker[Session], None, None]:
    db_file = tmp_path / "finops_test.db"
    db_url = f"sqlite:///{db_file}"
    command.upgrade(_make_alembic_config(db_url), "head")

    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    enable_sqlite_foreign_keys(engine)
    TestingSessionLocal = sessionmaker(
        bind=engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    try:
        yield TestingSessionLocal
    finally:
        engine.dispose()


@pytest.fixture()
def client(
    db_factory: sessionmaker[Session], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> Generator[TestClient, None, None]:
    reports_dir = tmp_path / "reports"
    monkeypatch.setenv("REPORTS_OUTPUT_DIR", str(reports_dir))
    get_settings.cache_clear()

    app = create_app()

    def _override_get_db() -> Generator[Session, None, None]:
        with db_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        get_settings.cache_clear()


def test_finops_mock_scan_detects_all_waste_categories_and_thresholds() -> None:
    result = run_finops_scan(mode="mock")
    assert result.mode == "mock"
    assert result.summary.is_heuristic_estimate is True
    assert "not guaranteed AWS billing truth" in result.summary.estimate_disclaimer
    assert result.summary.estimated_monthly_savings_usd > 0

    categories = {f.category for f in result.findings}
    assert {
        "unattached_ebs",
        "stale_snapshot",
        "idle_ec2",
        "gp2_to_gp3",
        "missing_tags",
    } == categories

    # Tightening snapshot threshold to 10d turns the 20d snapshot stale too
    strict_res = run_finops_scan(
        mode="mock",
        config=FinOpsConfig(snapshot_stale_days=10, ec2_idle_cpu_threshold=2.5),
    )
    assert strict_res.summary.by_category["stale_snapshot"] == 2
    assert strict_res.summary.by_category["idle_ec2"] == 1
    assert strict_res.summary.resources_scanned["total"] == 7
    assert 0.0 <= strict_res.summary.tag_compliance_percent <= 100.0
    assert strict_res.scan_metadata["pricing_reference"] == "aws-on-demand-heuristic-v1"

    # Unattached gp2 volume (vol-0a...00001) must NOT also be double-counted as gp2_to_gp3
    unattached_ids = {f.resource_id for f in result.findings if f.category == "unattached_ebs"}
    gp2_mig_ids = {f.resource_id for f in result.findings if f.category == "gp2_to_gp3"}
    assert unattached_ids.isdisjoint(gp2_mig_ids)

    # Multi-region mock breakdown populates regional and category savings metadata
    multi_res = run_finops_scan(
        mode="mock",
        config=FinOpsConfig(regions=["us-east-1", "us-west-2", "ap-south-1"]),
    )
    assert set(multi_res.summary.by_region.keys()) == {"us-east-1", "us-west-2", "ap-south-1"}
    assert (
        multi_res.summary.tagged_resources_count + multi_res.summary.untagged_resources_count
        == multi_res.summary.resources_scanned["total"]
    )
    assert sum(multi_res.summary.savings_by_region.values()) == pytest.approx(
        multi_res.summary.estimated_monthly_savings_usd, abs=0.05
    )


def test_finops_partial_permission_errors_degrade_gracefully() -> None:
    scanner = FinOpsScanner()
    now = datetime.now(timezone.utc)

    class _FakePaginator:
        def __init__(self, should_fail: bool, pages: list[dict[str, object]]) -> None:
            self.should_fail = should_fail
            self.pages = pages

        def paginate(self, **_kwargs: object) -> list[dict[str, object]]:
            if self.should_fail:
                raise ClientError(
                    {"Error": {"Code": "AccessDenied", "Message": "Not authorized"}},
                    "DescribeSnapshots",
                )
            return self.pages

    class _FakeEC2:
        def get_paginator(self, name: str) -> _FakePaginator:
            if name == "describe_volumes":
                return _FakePaginator(
                    False,
                    [
                        {
                            "Volumes": [
                                {
                                    "VolumeId": "vol-1",
                                    "State": "available",
                                    "VolumeType": "gp2",
                                    "Size": 100,
                                    "Attachments": [],
                                    "Tags": [],
                                }
                            ]
                        }
                    ],
                )
            if name == "describe_snapshots":
                return _FakePaginator(True, [])
            return _FakePaginator(False, [{"Reservations": []}])

    class _FakeCW:
        def get_metric_statistics(self, **_kwargs: object) -> dict[str, object]:
            return {"Datapoints": []}

    class _FakeSession:
        def client(self, service_name: str, **_kwargs: object) -> object:
            return _FakeEC2() if service_name == "ec2" else _FakeCW()

    findings, warnings = scanner._scan_aws_region(_FakeSession(), region="us-east-1", now=now)  # type: ignore[arg-type]
    assert len(findings) >= 2
    assert any("DescribeSnapshots" in w and "AccessDenied" in w for w in warnings)
    # Confirm timestamp math handles older snapshots cleanly too
    old_findings = scanner.evaluate_inventory(
        volumes=[],
        snapshots=[{"SnapshotId": "snap-old", "VolumeSize": 50, "StartTime": now - timedelta(days=120), "Tags": []}],
        instances=[],
        region="us-east-1",
        now=now,
    )
    assert any(f.category == "stale_snapshot" for f in old_findings)


def test_finops_integrated_into_scan_worker_and_csv_pdf_reports(
    client: TestClient, db_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    reg = client.post(
        "/api/auth/register",
        json={
            "email": "finops@example.com",
            "full_name": "FinOps Analyst",
            "password": "StrongPassword123!",
        },
    )
    assert reg.status_code == 201
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}

    # On-demand mock FinOps API endpoint works offline
    sample_resp = client.get("/api/finops/sample", headers=headers)
    assert sample_resp.status_code == 200
    assert sample_resp.json()["summary"]["is_heuristic_estimate"] is True

    account = client.post(
        "/api/accounts",
        headers=headers,
        json={
            "label": "FinOps Account",
            "auth_type": "profile",
            "profile_name": "finops-ro",
            "default_region": "us-east-1",
        },
    ).json()

    scan_resp = client.post(
        "/api/scans",
        headers=headers,
        json={
            "aws_account_id": account["id"],
            "scope": {"include_finops": True, "finops_mode": "mock"},
        },
    )
    assert scan_resp.status_code == 201
    scan_id = scan_resp.json()["id"]

    ocsf_payload = [
        {
            "severity": "Critical",
            "status": "New",
            "status_id": 1,
            "status_code": "PASS",
            "status_detail": "Root MFA enabled",
            "finding_info": {"uid": "uid-pass", "title": "Root MFA", "created_time_dt": "2026-12-29T00:00:00Z"},
            "resources": [{"uid": "arn:aws:iam::111122223333:root", "group": {"name": "iam"}, "region": "us-east-1"}],
            "cloud": {"account": {"uid": "111122223333"}, "provider": "aws", "region": "us-east-1"},
            "metadata": {"event_code": "iam_root_hardware_mfa_enabled"},
        }
    ]
    ocsf_file = tmp_path / "finops_scan.ocsf.json"
    ocsf_file.write_text(json.dumps(ocsf_payload), encoding="utf-8")

    run_once(
        session_factory=db_factory,
        runner=lambda **_kw: ProwlerRunResult(
            exit_code=0,
            output_file=ocsf_file,
            parsed=parse_ocsf_text(ocsf_file.read_text(encoding="utf-8")),
        ),
    )

    fetched_scan = client.get(f"/api/scans/{scan_id}", headers=headers).json()
    assert fetched_scan["score"] == 100.0
    assert fetched_scan["finops_report"]["summary"]["total_findings"] >= 5

    csv_report = client.post("/api/reports", headers=headers, json={"scan_id": scan_id, "format": "csv"}).json()
    csv_dl = client.get(f"/api/reports/{csv_report['id']}", headers=headers)
    assert csv_dl.status_code == 200
    rows = list(csv.DictReader(io.StringIO(csv_dl.text)))
    assert any(r["status_code"] == "FINOPS_WASTE" and "[FINOPS HEURISTIC ESTIMATE" in r["title"] for r in rows)

    pdf_report = client.post("/api/reports", headers=headers, json={"scan_id": scan_id, "format": "pdf"}).json()
    pdf_dl = client.get(f"/api/reports/{pdf_report['id']}", headers=headers)
    assert pdf_dl.status_code == 200
    assert pdf_dl.content.startswith(b"%PDF-")


def test_alert_payload_triggers_and_redacts_secrets() -> None:
    raw_url = "https://hooks.slack.com/services/T000000/B000000/secretToken123"
    assert redact_webhook_url(raw_url) == "https://hooks.slack.com/[REDACTED]"

    leaked = "AKIAIOSFODNN7EXAMPLE Bearer eyJhbGciOi.payload.sig postgresql://user:superpass@host:5432/db"
    cleaned = redact_secrets(leaked)
    assert "AKIAIOSFODNN7EXAMPLE" not in cleaned
    assert "superpass" not in cleaned
    assert "eyJhbGciOi" not in cleaned

    summary = build_slack_alert_payload(
        scan_id=str(uuid.uuid4()),
        account_label="Prod AKIAIOSFODNN7EXAMPLE",
        security_score=72.5,
        previous_score=85.0,
        critical_high_count=2,
        waste_savings_usd=80.5,
    )
    assert summary.triggered is True
    assert len(summary.reasons) == 3
    assert "AKIAIOSFODNN7EXAMPLE" not in json.dumps(summary.payload)

    sent_result = dispatch_webhook_alert(
        webhook_url=raw_url,
        summary=summary,
        enabled=True,
        sender=lambda _url, _payload: 200,
    )
    assert sent_result["sent"] is True
    assert sent_result["target"] == "https://hooks.slack.com/[REDACTED]"


def test_terraform_drift_check_script_handles_exit_codes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("scripts.check_drift.shutil.which", lambda _name: "/usr/bin/terraform")

    calls: list[list[str]] = []

    def _mock_runner(cmd: list[str], shell: bool = True, check: bool = False):
        assert shell is False
        assert check is False
        calls.append(cmd)
        if "plan" in cmd:
            return SimpleNamespace(returncode=2)
        return SimpleNamespace(returncode=0)

    exit_code = run_drift_check(tf_dir=REPO_ROOT / "infra" / "terraform", runner=_mock_runner)
    assert exit_code == 2
    assert any("plan" in c and "-detailed-exitcode" in c for c in calls)
