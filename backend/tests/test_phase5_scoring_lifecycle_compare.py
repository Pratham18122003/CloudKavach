"""Tests for CloudKavach score model, finding workflow lifecycle, and scan comparison."""

from __future__ import annotations

import copy
import json
import uuid
from collections.abc import Generator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.db.session import enable_sqlite_foreign_keys, get_db
from app.main import create_app
from app.parser import parse_ocsf_text
from app.services.prowler_runner import ProwlerExecutionError, ProwlerRunResult
from app.services.scoring import compute_security_score
from app.worker.scan_worker import _load_prior_finding_state, run_once

BACKEND_DIR = Path(__file__).resolve().parents[1]
SAMPLE_OCSF_PATH = Path(__file__).parent / "fixtures" / "sample_ocsf.json"


def _make_alembic_config(db_url: str) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    cfg.attributes["skip_settings_url"] = True
    return cfg


@pytest.fixture()
def db_factory(tmp_path: Path) -> Generator[sessionmaker[Session], None, None]:
    db_file = tmp_path / "phase5_test.db"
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
def client(db_factory: sessionmaker[Session]) -> Generator[TestClient, None, None]:
    app = create_app()

    def _override_get_db() -> Generator[Session, None, None]:
        with db_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as test_client:
        yield test_client


def _auth_headers(client: TestClient, email: str) -> dict[str, str]:
    resp = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "full_name": email.split("@")[0].title(),
            "password": "StrongPassword123!",
        },
    )
    assert resp.status_code == 201
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _make_record(
    *,
    check_id: str,
    title: str,
    severity: str,
    status_code: str,
    service: str,
    resource_id: str,
    region: str = "us-east-1",
    muted: bool = False,
) -> dict[str, object]:
    return {
        "severity": severity,
        "status": "Suppressed" if muted else "New",
        "status_id": 3 if muted else 1,
        "status_code": status_code,
        "status_detail": f"{check_id} -> {status_code}",
        "finding_info": {
            "uid": f"uid-{check_id}-{resource_id}",
            "title": title,
            "created_time_dt": "2026-12-24T10:00:00Z",
        },
        "resources": [
            {
                "uid": resource_id,
                "name": resource_id,
                "group": {"name": service},
                "region": region,
            }
        ],
        "cloud": {
            "account": {"uid": "111122223333"},
            "provider": "aws",
            "region": region,
        },
        "metadata": {"event_code": check_id},
    }


def test_custom_security_score_weights_and_exclusions() -> None:
    sample_parsed = parse_ocsf_text(SAMPLE_OCSF_PATH.read_text(encoding="utf-8"))
    # Critical FAIL (10) + Critical PASS (10); High MUTED, Low MANUAL, Informational PASS excluded
    res = compute_security_score(sample_parsed.findings)
    assert res.passed_weight == 10
    assert res.failed_weight == 10
    assert res.score == 50.0
    assert res.evaluated_count == 2
    assert res.excluded_count == 3

    # Mixed weights: High PASS (6) + Medium PASS (3) + Low FAIL (1) => 9 / 10 * 100 = 90.0
    mixed = parse_ocsf_text(
        json.dumps(
            [
                _make_record(
                    check_id="c1",
                    title="C1",
                    severity="High",
                    status_code="PASS",
                    service="iam",
                    resource_id="r1",
                ),
                _make_record(
                    check_id="c2",
                    title="C2",
                    severity="Medium",
                    status_code="PASS",
                    service="s3",
                    resource_id="r2",
                ),
                _make_record(
                    check_id="c3",
                    title="C3",
                    severity="Low",
                    status_code="FAIL",
                    service="ec2",
                    resource_id="r3",
                ),
            ]
        )
    )
    mixed_res = compute_security_score(mixed.findings)
    assert mixed_res.passed_weight == 9
    assert mixed_res.failed_weight == 1
    assert mixed_res.score == 90.0

    # Nothing evaluated -> score must be None (N/A)
    only_excluded = parse_ocsf_text(
        json.dumps(
            [
                _make_record(
                    check_id="c4",
                    title="C4",
                    severity="Informational",
                    status_code="PASS",
                    service="iam",
                    resource_id="r4",
                ),
                _make_record(
                    check_id="c5",
                    title="C5",
                    severity="Critical",
                    status_code="MANUAL",
                    service="iam",
                    resource_id="r5",
                ),
                _make_record(
                    check_id="c6",
                    title="C6",
                    severity="High",
                    status_code="FAIL",
                    service="iam",
                    resource_id="r6",
                    muted=True,
                ),
            ]
        )
    )
    none_res = compute_security_score(only_excluded.findings)
    assert none_res.score is None
    assert none_res.passed_weight == 0
    assert none_res.failed_weight == 0


def test_finding_workflow_persistence_auto_reopen_and_scan_comparison(
    client: TestClient, db_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    headers = _auth_headers(client, "secops@example.com")
    other_headers = _auth_headers(client, "outsider@example.com")

    account = client.post(
        "/api/accounts",
        headers=headers,
        json={
            "label": "Audit Sandbox",
            "auth_type": "profile",
            "profile_name": "audit-ro",
            "default_region": "us-east-1",
        },
    ).json()

    # Scan 1: 3 FAILs (s3_public, iam_key, ec2_sg) + 1 PASS (kms_rot)
    scan1_records = [
        _make_record(
            check_id="s3_public",
            title="S3 public access",
            severity="Critical",
            status_code="FAIL",
            service="s3",
            resource_id="arn:aws:s3:::bucket-1",
        ),
        _make_record(
            check_id="iam_key",
            title="IAM root key",
            severity="High",
            status_code="FAIL",
            service="iam",
            resource_id="arn:aws:iam::111122223333:root",
        ),
        _make_record(
            check_id="ec2_sg",
            title="Open SSH",
            severity="Medium",
            status_code="FAIL",
            service="ec2",
            resource_id="sg-123",
        ),
        _make_record(
            check_id="kms_rot",
            title="KMS rotation",
            severity="Low",
            status_code="PASS",
            service="kms",
            resource_id="key-1",
        ),
    ]
    scan1 = client.post("/api/scans", headers=headers, json={"aws_account_id": account["id"]}).json()
    f1 = tmp_path / "scan1.ocsf.json"
    f1.write_text(json.dumps(scan1_records), encoding="utf-8")
    run_once(
        session_factory=db_factory,
        runner=lambda **_kw: ProwlerRunResult(
            exit_code=3, output_file=f1, parsed=parse_ocsf_text(f1.read_text(encoding="utf-8"))
        ),
    )

    # Scan 1 weights: PASS=1 (Low), FAIL=10+6+3=19 => 1/20*100 = 5.0
    s1_detail = client.get(f"/api/scans/{scan1['id']}", headers=headers).json()
    assert s1_detail["score"] == 5.0
    assert s1_detail["passed_weight"] == 1
    assert s1_detail["failed_weight"] == 19

    # Update workflow statuses in Scan 1:
    # - s3_public -> resolved (will fail again in Scan 2 -> MUST auto-reopen to 'open')
    # - iam_key -> in_progress (will fail again in Scan 2 -> MUST stay 'in_progress')
    # - ec2_sg -> accepted_risk (will PASS in Scan 2 -> persists 'accepted_risk' & marked 'fixed' in compare)
    scan1_findings = {
        item["check_id"]: item
        for item in client.get(f"/api/findings?scan_id={scan1['id']}", headers=headers).json()["items"]
    }

    assert (
        client.patch(
            f"/api/findings/{scan1_findings['s3_public']['id']}",
            headers=other_headers,
            json={"workflow_status": "resolved"},
        ).status_code
        == 404
    )
    assert (
        client.patch(
            f"/api/findings/{scan1_findings['s3_public']['id']}",
            headers=headers,
            json={"workflow_status": "resolved"},
        ).json()["workflow_status"]
        == "resolved"
    )
    assert (
        client.patch(
            f"/api/findings/{scan1_findings['iam_key']['id']}",
            headers=headers,
            json={"workflow_status": "in_progress"},
        ).json()["workflow_status"]
        == "in_progress"
    )
    assert (
        client.patch(
            f"/api/findings/{scan1_findings['ec2_sg']['id']}",
            headers=headers,
            json={"workflow_status": "accepted_risk"},
        ).json()["workflow_status"]
        == "accepted_risk"
    )

    # Scan 2 (full scope):
    # - s3_public: still FAIL -> reopened to 'open'
    # - iam_key: still FAIL -> stays 'in_progress'
    # - ec2_sg: now PASS -> fixed!
    # - kms_rot: still PASS
    # - rds_enc: NEW FAIL!
    scan2_records = copy.deepcopy(scan1_records)
    scan2_records[2]["status_code"] = "PASS"
    scan2_records.append(
        _make_record(
            check_id="rds_enc",
            title="RDS encryption",
            severity="High",
            status_code="FAIL",
            service="rds",
            resource_id="db-prod",
        )
    )
    scan2 = client.post("/api/scans", headers=headers, json={"aws_account_id": account["id"]}).json()
    f2 = tmp_path / "scan2.ocsf.json"
    f2.write_text(json.dumps(scan2_records), encoding="utf-8")
    run_once(
        session_factory=db_factory,
        runner=lambda **_kw: ProwlerRunResult(
            exit_code=3, output_file=f2, parsed=parse_ocsf_text(f2.read_text(encoding="utf-8"))
        ),
    )

    scan2_findings = {
        item["check_id"]: item
        for item in client.get(f"/api/findings?scan_id={scan2['id']}", headers=headers).json()["items"]
    }
    assert scan2_findings["s3_public"]["workflow_status"] == "open"  # auto-reopened!
    assert scan2_findings["iam_key"]["workflow_status"] == "in_progress"  # persisted!
    assert scan2_findings["ec2_sg"]["workflow_status"] == "accepted_risk"  # persisted!
    assert scan2_findings["rds_enc"]["workflow_status"] == "open"

    # Compare Scan 2 vs Scan 1
    cmp_resp = client.get(f"/api/scans/{scan2['id']}/compare", headers=headers)
    assert cmp_resp.status_code == 200
    cmp_data = cmp_resp.json()
    assert cmp_data["is_partial_or_failed"] is False
    assert cmp_data["counts"] == {"new": 1, "fixed": 1, "still_open": 2}
    assert cmp_data["score_delta"] is not None
    assert [f["check_id"] for f in cmp_data["new"]] == ["rds_enc"]
    assert [f["check_id"] for f in cmp_data["fixed"]] == ["ec2_sg"]
    # Severity-sorted: Critical (s3_public) before High (iam_key)
    assert [f["check_id"] for f in cmp_data["still_open"]] == ["s3_public", "iam_key"]

    # Batched fingerprint lookup handles >1000 fingerprints cleanly on SQLite & Postgres
    with db_factory() as db:
        many_fps = [f"{i:064x}" for i in range(1150)]
        many_fps.append(scan2_findings["iam_key"]["fingerprint"])
        batched = _load_prior_finding_state(
            db, aws_account_id=uuid.UUID(account["id"]), fingerprints=many_fps
        )
        assert batched[scan2_findings["iam_key"]["fingerprint"]][0] == "in_progress"

    # Partial scan (scoped to s3 only) must NEVER mark iam_key or rds_enc as fixed
    partial_scan = client.post(
        "/api/scans",
        headers=headers,
        json={"aws_account_id": account["id"], "scope": {"services": ["s3"]}},
    ).json()
    f_partial = tmp_path / "partial.ocsf.json"
    f_partial.write_text(json.dumps([scan2_records[0]]), encoding="utf-8")
    run_once(
        session_factory=db_factory,
        runner=lambda **_kw: ProwlerRunResult(
            exit_code=3,
            output_file=f_partial,
            parsed=parse_ocsf_text(f_partial.read_text(encoding="utf-8")),
        ),
    )
    partial_cmp = client.get(
        f"/api/scans/{partial_scan['id']}/compare?baseline_scan_id={scan2['id']}",
        headers=headers,
    ).json()
    assert partial_cmp["is_partial_or_failed"] is True
    assert partial_cmp["fixed"] == []
    assert partial_cmp["counts"]["fixed"] == 0

    # Failed scan must NEVER mark anything as fixed
    failed_scan = client.post(
        "/api/scans",
        headers=headers,
        json={"aws_account_id": account["id"]},
    ).json()

    def _boom(**_kw: object) -> ProwlerRunResult:
        raise ProwlerExecutionError("Simulated crash")

    run_once(session_factory=db_factory, runner=_boom)
    failed_cmp = client.get(f"/api/scans/{failed_scan['id']}/compare", headers=headers).json()
    assert failed_cmp["is_partial_or_failed"] is True
    assert failed_cmp["fixed"] == []
    assert failed_cmp["counts"] == {"new": 0, "fixed": 0, "still_open": 0}
