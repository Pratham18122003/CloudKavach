"""Security tests and CSV/PDF report export tests for CloudKavach."""

from __future__ import annotations

import ast
import csv
import io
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

from app.core.config import get_settings
from app.db.session import enable_sqlite_foreign_keys, get_db
from app.main import create_app
from app.models import Report
from app.parser import parse_ocsf_text
from app.services.prowler_runner import ProwlerRunResult
from app.services.report_generator import sanitize_csv_cell
from app.worker.scan_worker import run_once

BACKEND_DIR = Path(__file__).resolve().parents[1]


def _make_alembic_config(db_url: str) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    cfg.attributes["skip_settings_url"] = True
    return cfg


@pytest.fixture()
def db_factory(tmp_path: Path) -> Generator[sessionmaker[Session], None, None]:
    db_file = tmp_path / "phase7_test.db"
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


def test_csv_formula_injection_neutralization() -> None:
    dangerous_inputs = [
        "=cmd|'/C calc'!A0",
        "+1+1",
        "-2+3",
        "@SUM(1+1)",
        "\t=HYPERLINK(\"http://evil\")",
        "\r=1+1",
        "  =1+1",
    ]
    for raw in dangerous_inputs:
        sanitized = sanitize_csv_cell(raw)
        assert sanitized.startswith("'"), f"Failed to neutralize: {raw!r}"

    assert sanitize_csv_cell("arn:aws:s3:::safe-bucket") == "arn:aws:s3:::safe-bucket"
    assert sanitize_csv_cell(None) == ""
    assert sanitize_csv_cell("") == ""


def test_reports_auth_ownership_csv_and_pdf_exports(
    client: TestClient, db_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    owner_headers = _auth_headers(client, "owner@example.com")
    attacker_headers = _auth_headers(client, "attacker@example.com")

    account = client.post(
        "/api/accounts",
        headers=owner_headers,
        json={
            "label": "Audit Account",
            "auth_type": "profile",
            "profile_name": "audit-ro",
            "default_region": "us-east-1",
        },
    ).json()

    # Queued scan cannot be exported yet (409)
    scan = client.post(
        "/api/scans",
        headers=owner_headers,
        json={"aws_account_id": account["id"]},
    ).json()
    assert (
        client.post(
            "/api/reports",
            headers=owner_headers,
            json={"scan_id": scan["id"], "format": "csv"},
        ).status_code
        == 409
    )

    # Complete the scan with a finding containing dangerous CSV formula payloads
    ocsf_payload = [
        {
            "severity": "Critical",
            "status": "New",
            "status_id": 1,
            "status_code": "FAIL",
            "status_detail": "=cmd|'/C calc'!A0",
            "finding_info": {
                "uid": "uid-formula-test",
                "title": "@SUM(1+1) S3 Public Bucket",
                "created_time_dt": "2026-12-24T12:00:00Z",
            },
            "remediation": {"desc": "+Enable S3 Block Public Access"},
            "resources": [
                {
                    "uid": "arn:aws:s3:::sample-bucket",
                    "name": "sample-bucket",
                    "group": {"name": "s3"},
                    "region": "us-east-1",
                }
            ],
            "cloud": {"account": {"uid": "111122223333"}, "provider": "aws", "region": "us-east-1"},
            "metadata": {"event_code": "s3_bucket_level_public_access_block"},
        }
    ]
    ocsf_file = tmp_path / "formula_test.ocsf.json"
    ocsf_file.write_text(json.dumps(ocsf_payload), encoding="utf-8")
    run_once(
        session_factory=db_factory,
        runner=lambda **_kw: ProwlerRunResult(
            exit_code=3,
            output_file=ocsf_file,
            parsed=parse_ocsf_text(ocsf_file.read_text(encoding="utf-8")),
        ),
    )

    # Generate and download CSV report
    csv_create = client.post(
        "/api/reports",
        headers=owner_headers,
        json={"scan_id": scan["id"], "format": "csv"},
    )
    assert csv_create.status_code == 201
    csv_report_id = csv_create.json()["id"]

    # Unauthenticated and cross-user requests are blocked
    assert client.get(f"/api/reports/{csv_report_id}").status_code == 401
    assert client.get(f"/api/reports/{csv_report_id}", headers=attacker_headers).status_code == 404
    assert (
        client.post(
            "/api/reports",
            headers=attacker_headers,
            json={"scan_id": scan["id"], "format": "csv"},
        ).status_code
        == 404
    )

    csv_dl = client.get(f"/api/reports/{csv_report_id}", headers=owner_headers)
    assert csv_dl.status_code == 200
    assert csv_dl.headers["content-type"].startswith("text/csv")
    assert csv_dl.headers.get("x-content-type-options") == "nosniff"

    # Simulate ephemeral /tmp eviction on serverless: delete file and verify regeneration from DB
    with db_factory() as db:
        stored_report = db.get(Report, uuid.UUID(csv_report_id))
        assert stored_report is not None
        Path(stored_report.file_path).unlink()
        assert not Path(stored_report.file_path).exists()

    csv_regen = client.get(f"/api/reports/{csv_report_id}", headers=owner_headers)
    assert csv_regen.status_code == 200
    assert csv_regen.text == csv_dl.text

    rows = list(csv.DictReader(io.StringIO(csv_dl.text)))
    assert len(rows) == 1
    assert rows[0]["title"].startswith("'@SUM")
    assert rows[0]["status_detail"].startswith("'=cmd")
    assert rows[0]["remediation"].startswith("'+Enable")

    # Generate and download PDF report
    pdf_create = client.post(
        "/api/reports",
        headers=owner_headers,
        json={"scan_id": scan["id"], "format": "pdf"},
    )
    assert pdf_create.status_code == 201
    pdf_report_id = pdf_create.json()["id"]

    pdf_dl = client.get(f"/api/reports/{pdf_report_id}", headers=owner_headers)
    assert pdf_dl.status_code == 200
    assert pdf_dl.headers["content-type"] == "application/pdf"
    assert pdf_dl.content.startswith(b"%PDF-")
    assert len(pdf_dl.content) > 500

    # List reports returns only owner's 2 reports
    assert len(client.get("/api/reports", headers=owner_headers).json()) == 2
    assert len(client.get("/api/reports", headers=attacker_headers).json()) == 0


def test_security_no_shell_true_and_report_path_traversal_blocked(
    client: TestClient, db_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    runner_src = (BACKEND_DIR / "app" / "services" / "prowler_runner.py").read_text(encoding="utf-8")
    tree = ast.parse(runner_src)
    subprocess_calls = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "run"
    ]
    assert len(subprocess_calls) == 1
    shell_kw = [kw for kw in subprocess_calls[0].keywords if kw.arg == "shell"]
    assert len(shell_kw) == 1
    assert isinstance(shell_kw[0].value, ast.Constant) and shell_kw[0].value.value is False

    owner_headers = _auth_headers(client, "traversal@example.com")
    account = client.post(
        "/api/accounts",
        headers=owner_headers,
        json={
            "label": "Safe Account",
            "auth_type": "profile",
            "profile_name": "safe-ro",
            "default_region": "us-east-1",
        },
    ).json()
    scan = client.post(
        "/api/scans",
        headers=owner_headers,
        json={"aws_account_id": account["id"]},
    ).json()

    ocsf_file = tmp_path / "empty.ocsf.json"
    ocsf_file.write_text("[]", encoding="utf-8")
    run_once(
        session_factory=db_factory,
        runner=lambda **_kw: ProwlerRunResult(
            exit_code=0, output_file=ocsf_file, parsed=parse_ocsf_text("[]")
        ),
    )

    rep = client.post(
        "/api/reports",
        headers=owner_headers,
        json={"scan_id": scan["id"], "format": "csv"},
    ).json()

    # Tamper DB file_path to point outside reports_output_dir -> must be blocked (404)
    outside_file = tmp_path / "secret.txt"
    outside_file.write_text("sensitive", encoding="utf-8")
    with db_factory() as db:
        row = db.get(Report, uuid.UUID(rep["id"]))
        assert row is not None
        row.file_path = str(outside_file)
        db.commit()

    assert client.get(f"/api/reports/{rep['id']}", headers=owner_headers).status_code == 404
