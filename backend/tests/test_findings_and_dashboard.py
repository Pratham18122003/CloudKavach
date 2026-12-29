"""Tests for /api/findings, /api/findings/{id}, and /api/dashboard/summary."""

from __future__ import annotations

import shutil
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
from app.parser import parse_ocsf_file
from app.services.prowler_runner import ProwlerRunResult
from app.worker.scan_worker import run_once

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
    db_file = tmp_path / "phase4_test.db"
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


def test_dashboard_and_findings_search_filter_detail_and_isolation(
    client: TestClient, db_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    headers_a = _auth_headers(client, "owner@example.com")
    headers_b = _auth_headers(client, "other@example.com")

    # Empty dashboard before any accounts or scans
    empty_dash = client.get("/api/dashboard/summary", headers=headers_a).json()
    assert empty_dash["total_accounts"] == 0
    assert empty_dash["total_scans"] == 0
    assert empty_dash["security_score"] is None
    assert empty_dash["latest_scan"] is None

    account = client.post(
        "/api/accounts",
        headers=headers_a,
        json={
            "label": "Sample Sandbox",
            "auth_type": "profile",
            "profile_name": "sample-ro",
            "default_region": "us-east-1",
        },
    ).json()

    scan = client.post(
        "/api/scans",
        headers=headers_a,
        json={"aws_account_id": account["id"]},
    ).json()

    parsed_sample = parse_ocsf_file(SAMPLE_OCSF_PATH)
    fake_output = tmp_path / "sample.ocsf.json"
    shutil.copyfile(SAMPLE_OCSF_PATH, fake_output)

    run_once(
        session_factory=db_factory,
        runner=lambda **_kw: ProwlerRunResult(exit_code=3, output_file=fake_output, parsed=parsed_sample),
    )

    dash = client.get("/api/dashboard/summary", headers=headers_a).json()
    assert dash["total_accounts"] == 1
    assert dash["total_scans"] == 1
    assert dash["latest_scan"]["id"] == scan["id"]
    assert dash["total_findings"] == 5
    assert dash["failed_findings"] == 1
    assert dash["security_score"] == 50.0
    assert {b["name"]: b["count"] for b in dash["severity_breakdown"]}["Critical"] == 1
    assert {b["name"]: b["count"] for b in dash["status_breakdown"]} == {
        "FAIL": 1,
        "PASS": 2,
        "MUTED": 1,
        "MANUAL": 1,
    }
    assert dash["service_breakdown"] == [{"name": "s3", "count": 1}]
    assert "s3" in dash["available_services"]
    assert "us-east-1" in dash["available_regions"]

    # Search and filter findings
    all_findings = client.get("/api/findings", headers=headers_a).json()
    assert all_findings["total"] == 5
    assert len(all_findings["items"]) == 5

    s3_search = client.get("/api/findings?q=public-logs&severity=Critical&status_code=FAIL", headers=headers_a).json()
    assert s3_search["total"] == 1
    finding_id = s3_search["items"][0]["id"]
    assert s3_search["items"][0]["check_id"] == "s3_bucket_level_public_access_block"

    # FAIL filter excludes muted findings, while MUTED filter surfaces them
    fail_only = client.get("/api/findings?status_code=FAIL", headers=headers_a).json()
    assert fail_only["total"] == 1
    muted_only = client.get("/api/findings?status_code=MUTED", headers=headers_a).json()
    assert muted_only["total"] == 1
    assert muted_only["items"][0]["is_muted"] is True

    # Detail endpoint returns remediation & compliance
    detail = client.get(f"/api/findings/{finding_id}", headers=headers_a).json()
    assert "Enable S3 Block Public Access" in (detail["remediation_desc"] or "")
    assert detail["compliance"] == {"CIS-3.0": ["2.1.4"]}

    # Per-user access control: user B cannot see user A's findings
    assert client.get("/api/findings", headers=headers_b).json()["total"] == 0
    assert client.get(f"/api/findings/{finding_id}", headers=headers_b).status_code == 404

    # Security headers and severity-first sorting
    sev_resp = client.get("/api/findings?sort=severity", headers=headers_a)
    assert sev_resp.status_code == 200
    assert sev_resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert sev_resp.headers.get("X-Frame-Options") == "DENY"
    assert sev_resp.headers.get("Referrer-Policy") == "no-referrer"
    assert sev_resp.headers.get("Cache-Control") == "no-store"
    sorted_severities = [item["severity"] for item in sev_resp.json()["items"]]
    assert sorted_severities[0] == "Critical"

    # Enriched dashboard metadata and regional/workflow/compliance charts
    assert dash["region_breakdown"] == [{"name": "us-east-1", "count": 1}]
    assert {b["name"]: b["count"] for b in dash["workflow_breakdown"]}["open"] == 1
    assert dash["compliance_breakdown"] == [{"name": "CIS-3.0", "count": 1}]
    assert dash["scan_metadata"]["is_sample_preview"] is False
    assert dash["scan_metadata"]["exit_code_meaning"].startswith("3")

    # Offline sample preview + idempotent sample workspace seeding for user B
    sample_preview = client.get("/api/dashboard/sample", headers=headers_b)
    assert sample_preview.status_code == 200
    preview_body = sample_preview.json()
    assert preview_body["scan_metadata"]["is_sample_preview"] is True
    assert preview_body["finops_summary"]["is_heuristic_estimate"] is True
    assert len(preview_body["region_breakdown"]) >= 2

    seeded = client.post("/api/dashboard/sample-workspace", headers=headers_b)
    assert seeded.status_code == 201
    seeded_body = seeded.json()
    assert seeded_body["total_accounts"] == 1
    assert seeded_body["total_scans"] == 2
    assert seeded_body["finops_summary"]["total_findings"] >= 5
    # Second call is idempotent without duplicating accounts
    seeded_again = client.post("/api/dashboard/sample-workspace", headers=headers_b)
    assert seeded_again.status_code == 201
    assert seeded_again.json()["total_accounts"] == 1

    # Bulk workflow status update updates owned findings in one roundtrip
    b_findings = client.get("/api/findings", headers=headers_b).json()["items"]
    bulk_ids = [item["id"] for item in b_findings[:2]]
    bulk_resp = client.patch(
        "/api/findings/bulk",
        headers=headers_b,
        json={"finding_ids": bulk_ids, "workflow_status": "in_progress"},
    )
    assert bulk_resp.status_code == 200
    assert bulk_resp.json()["updated_count"] == len(bulk_ids)
    # Cross-user bulk update must reject unowned IDs
    assert (
        client.patch(
            "/api/findings/bulk",
            headers=headers_a,
            json={"finding_ids": bulk_ids, "workflow_status": "resolved"},
        ).status_code
        == 404
    )
