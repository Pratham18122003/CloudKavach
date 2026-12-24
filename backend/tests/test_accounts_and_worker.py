"""Tests for AWS account validation, scan queueing, Prowler runner, and scan worker."""

from __future__ import annotations

import shutil
import subprocess
import uuid
from collections.abc import Generator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from alembic import command
from alembic.config import Config
from botocore.exceptions import ClientError, ProfileNotFound
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.db.session import enable_sqlite_foreign_keys, get_db
from app.main import create_app
from app.models import Finding, Scan
from app.parser import parse_ocsf_file
from app.services.prowler_runner import (
    ProwlerExecutionError,
    ProwlerRunResult,
    build_prowler_command,
    build_safe_subprocess_env,
    run_prowler_scan,
)
from app.worker.scan_worker import (
    claim_next_queued_scan,
    process_scan,
    recover_stale_scans,
    run_once,
)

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
    db_file = tmp_path / "phase3_test.db"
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


def _register_and_auth_headers(client: TestClient, email: str) -> dict[str, str]:
    resp = client.post(
        "/api/auth/register",
        json={
            "email": email,
            "full_name": email.split("@")[0].title(),
            "password": "StrongPassword123!",
        },
    )
    assert resp.status_code == 201
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_account_crud_validation_and_ownership_isolation(client: TestClient) -> None:
    headers_a = _register_and_auth_headers(client, "usera@example.com")
    headers_b = _register_and_auth_headers(client, "userb@example.com")

    # Reject CLI argument injection attempts and malformed ARNs
    assert (
        client.post(
            "/api/accounts",
            headers=headers_a,
            json={
                "label": "Injected Profile",
                "auth_type": "profile",
                "profile_name": "--help",
            },
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/api/accounts",
            headers=headers_a,
            json={
                "label": "Bad Role",
                "auth_type": "role_arn",
                "role_arn": "not-an-arn",
            },
        ).status_code
        == 422
    )

    acc_resp = client.post(
        "/api/accounts",
        headers=headers_a,
        json={
            "label": "Sandbox ReadOnly",
            "auth_type": "role_arn",
            "role_arn": "arn:aws:iam::111122223333:role/CloudGuardReadOnly",
            "external_id": "cloudguard-ext-123",
            "default_region": "us-east-1",
        },
    )
    assert acc_resp.status_code == 201
    account_id = acc_resp.json()["id"]

    # User B cannot see, validate, scan, or delete User A's account
    assert client.get("/api/accounts", headers=headers_b).json() == []
    assert (
        client.post(
            "/api/accounts/validate",
            headers=headers_b,
            json={"account_id": account_id},
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/api/scans",
            headers=headers_b,
            json={"aws_account_id": account_id},
        ).status_code
        == 404
    )
    assert client.delete(f"/api/accounts/{account_id}", headers=headers_b).status_code == 404

    assert client.delete(f"/api/accounts/{account_id}", headers=headers_a).status_code == 204


def test_aws_sts_validation_role_and_profile_mocked(client: TestClient) -> None:
    headers = _register_and_auth_headers(client, "validator@example.com")
    create_resp = client.post(
        "/api/accounts",
        headers=headers,
        json={
            "label": "Audit Role",
            "auth_type": "role_arn",
            "role_arn": "arn:aws:iam::111122223333:role/CloudGuardReadOnly",
            "external_id": "ext-id-99",
            "default_region": "us-east-1",
        },
    )
    account_id = create_resp.json()["id"]

    mock_base_sts = MagicMock()
    mock_base_sts.assume_role.return_value = {
        "Credentials": {
            "AccessKeyId": "ASIATEMPACCESSKEY",
            "SecretAccessKey": "temp-secret-never-return",
            "SessionToken": "temp-session-token-never-return",
        }
    }
    mock_session = MagicMock()
    mock_session.client.return_value = mock_base_sts

    mock_temp_sts = MagicMock()
    mock_temp_sts.get_caller_identity.return_value = {
        "Account": "111122223333",
        "Arn": "arn:aws:sts::111122223333:assumed-role/CloudGuardReadOnly/CloudGuardValidation",
    }

    with (
        patch("app.services.aws_validator.boto3.Session", return_value=mock_session),
        patch("app.services.aws_validator.boto3.client", return_value=mock_temp_sts),
    ):
        val_resp = client.post(
            "/api/accounts/validate",
            headers=headers,
            json={"account_id": account_id},
        )

    assert val_resp.status_code == 200
    data = val_resp.json()
    assert data["valid"] is True
    assert data["aws_account_id"] == "111122223333"
    assert data["validated_at"] is not None
    # Verify temporary credentials are never leaked in responses
    raw_text = val_resp.text
    assert "ASIATEMPACCESSKEY" not in raw_text
    assert "temp-secret" not in raw_text
    assert "temp-session-token" not in raw_text

    # Account record now has validated aws_account_id & timestamp
    accounts = client.get("/api/accounts", headers=headers).json()
    assert accounts[0]["aws_account_id"] == "111122223333"
    assert accounts[0]["last_validated_at"] is not None

    # ProfileNotFound and ClientError map cleanly to valid=False
    with patch(
        "app.services.aws_validator.boto3.Session",
        side_effect=ProfileNotFound(profile="missing-prof"),
    ):
        missing_resp = client.post(
            "/api/accounts/validate",
            headers=headers,
            json={
                "auth_type": "profile",
                "profile_name": "missing-prof",
                "default_region": "us-east-1",
            },
        )
    assert missing_resp.status_code == 200
    assert missing_resp.json()["valid"] is False

    mock_base_sts.assume_role.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Not authorized"}},
        "AssumeRole",
    )
    with patch("app.services.aws_validator.boto3.Session", return_value=mock_session):
        denied_resp = client.post(
            "/api/accounts/validate",
            headers=headers,
            json={"account_id": account_id},
        )
    assert denied_resp.status_code == 200
    assert denied_resp.json()["valid"] is False
    assert "AccessDenied" in denied_resp.json()["detail"]


def test_prowler_runner_command_exit_code_3_and_failures(tmp_path: Path) -> None:
    fake_bin = tmp_path / "prowler.exe"
    fake_bin.write_text("stub", encoding="utf-8")

    cmd = build_prowler_command(
        prowler_bin=fake_bin,
        auth_type="role_arn",
        profile_name=None,
        role_arn="arn:aws:iam::111122223333:role/CloudGuardReadOnly",
        external_id="ext-123",
        output_dir=tmp_path / "out",
        output_filename="scan_abc",
        regions=["us-east-1"],
        services=["s3"],
        checks=["s3_bucket_level_public_access_block"],
    )
    assert cmd[0] == str(fake_bin)
    assert "--output-formats" in cmd and "json-ocsf" in cmd
    assert "--role" in cmd and "--external-id" in cmd

    cfg = Settings(
        prowler_bin=str(fake_bin),
        prowler_output_dir=str(tmp_path / "scans"),
        prowler_timeout_seconds=30,
        prowler_max_output_bytes=1024 * 1024,
    )
    scan_id = uuid.uuid4()

    def _fake_run_exit_3(cmd_args: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        assert _kwargs.get("shell") is False
        out_dir = Path(cmd_args[cmd_args.index("--output-directory") + 1])
        stem = cmd_args[cmd_args.index("--output-filename") + 1]
        shutil.copyfile(SAMPLE_OCSF_PATH, out_dir / f"{stem}.ocsf.json")
        return subprocess.CompletedProcess(args=cmd_args, returncode=3, stdout="", stderr="")

    with patch("app.services.prowler_runner.subprocess.run", side_effect=_fake_run_exit_3):
        result = run_prowler_scan(
            scan_id=scan_id,
            auth_type="profile",
            profile_name="readonly-audit",
            regions=["us-east-1"],
            settings=cfg,
        )
    assert result.exit_code == 3
    assert result.parsed.total_records == 5

    # Non-zero exit code other than 3 must fail
    with patch(
        "app.services.prowler_runner.subprocess.run",
        return_value=subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr="boom"),
    ):
        with pytest.raises(ProwlerExecutionError, match="exited with code 1"):
            run_prowler_scan(
                scan_id=uuid.uuid4(),
                auth_type="profile",
                profile_name="readonly-audit",
                settings=cfg,
            )

    # Timeout must fail cleanly
    with patch(
        "app.services.prowler_runner.subprocess.run",
        side_effect=subprocess.TimeoutExpired(cmd=cmd, timeout=30),
    ):
        with pytest.raises(ProwlerExecutionError, match="timed out"):
            run_prowler_scan(
                scan_id=uuid.uuid4(),
                auth_type="profile",
                profile_name="readonly-audit",
                settings=cfg,
            )


def test_scan_queue_single_active_lock_and_worker_lifecycle(
    client: TestClient, db_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    headers = _register_and_auth_headers(client, "scanner@example.com")
    acc = client.post(
        "/api/accounts",
        headers=headers,
        json={
            "label": "Dev Account",
            "auth_type": "profile",
            "profile_name": "dev-readonly",
            "default_region": "us-east-1",
        },
    ).json()
    account_id = acc["id"]

    # Queue first scan
    scan_resp = client.post(
        "/api/scans",
        headers=headers,
        json={
            "aws_account_id": account_id,
            "scope": {"regions": ["us-east-1"], "services": ["s3", "iam"]},
        },
    )
    assert scan_resp.status_code == 201
    scan_id = scan_resp.json()["id"]
    assert scan_resp.json()["status"] == "queued"

    # Second concurrent scan for the same account must be blocked (409)
    dup_scan = client.post(
        "/api/scans",
        headers=headers,
        json={"aws_account_id": account_id},
    )
    assert dup_scan.status_code == 409

    # Account cannot be deleted while a scan is active
    assert client.delete(f"/api/accounts/{account_id}", headers=headers).status_code == 409

    # Worker claims and completes scan using sanitised sample OCSF output (exit code 3)
    parsed_sample = parse_ocsf_file(SAMPLE_OCSF_PATH)
    fake_output = tmp_path / "scan_result.ocsf.json"
    shutil.copyfile(SAMPLE_OCSF_PATH, fake_output)

    def _mock_runner(**_kwargs: object) -> ProwlerRunResult:
        return ProwlerRunResult(exit_code=3, output_file=fake_output, parsed=parsed_sample)

    processed_id = run_once(session_factory=db_factory, runner=_mock_runner)
    assert str(processed_id) == scan_id

    # No more queued scans
    assert run_once(session_factory=db_factory, runner=_mock_runner) is None

    status_resp = client.get(f"/api/scans/{scan_id}", headers=headers)
    assert status_resp.status_code == 200
    body = status_resp.json()
    assert body["status"] == "completed"
    assert body["prowler_exit_code"] == 3
    assert body["total_findings"] == 5
    assert body["failed_findings"] == 1

    with db_factory() as db:
        persisted_findings = db.scalars(
            select(Finding).where(Finding.scan_id == uuid.UUID(scan_id))
        ).all()
        assert len(persisted_findings) == 5

    # Now that scan is completed, a new scan can be queued and tested for failure handling
    scan2_resp = client.post(
        "/api/scans",
        headers=headers,
        json={"aws_account_id": account_id},
    )
    assert scan2_resp.status_code == 201
    scan2_id = scan2_resp.json()["id"]

    def _failing_runner(**_kwargs: object) -> ProwlerRunResult:
        raise ProwlerExecutionError("Simulated Prowler crash (exit 2)")

    with db_factory() as db:
        claimed = claim_next_queued_scan(db)
        assert str(claimed) == scan2_id
        failed_scan = process_scan(db, claimed, runner=_failing_runner)
        assert failed_scan.status == "failed"
        assert "Simulated Prowler crash" in (failed_scan.error_message or "")
        assert db.scalars(select(Finding).where(Finding.scan_id == claimed)).all() == []


def test_subprocess_env_sanitization_scope_dedup_and_stale_recovery(
    client: TestClient, db_factory: sessionmaker[Session]
) -> None:
    safe_env = build_safe_subprocess_env(
        {
            "PATH": "C:\\Windows\\System32",
            "AWS_PROFILE": "readonly",
            "SECRET_KEY": "super-secret-jwt-key",
            "DATABASE_URL": "postgresql+psycopg://user:pass@localhost/db",
            "UNRELATED_TOKEN": "should-be-stripped",
        }
    )
    assert safe_env["PATH"] == "C:\\Windows\\System32"
    assert safe_env["AWS_PROFILE"] == "readonly"
    assert "SECRET_KEY" not in safe_env
    assert "DATABASE_URL" not in safe_env
    assert "UNRELATED_TOKEN" not in safe_env

    headers = _register_and_auth_headers(client, "ops@example.com")
    acc = client.post(
        "/api/accounts",
        headers=headers,
        json={
            "label": "Prod ReadOnly",
            "auth_type": "profile",
            "profile_name": "prod-ro",
            "default_region": "us-east-1",
        },
    ).json()
    account_id = acc["id"]
    assert client.get(f"/api/accounts/{account_id}", headers=headers).status_code == 200

    # Duplicate regions/services/checks in scope are deduplicated cleanly
    scan_resp = client.post(
        "/api/scans",
        headers=headers,
        json={
            "aws_account_id": account_id,
            "scope": {
                "regions": ["us-east-1", "us-east-1", "us-west-2"],
                "services": ["s3", "s3"],
            },
        },
    )
    assert scan_resp.status_code == 201
    assert scan_resp.json()["scan_scope"]["regions"] == ["us-east-1", "us-west-2"]
    assert scan_resp.json()["scan_scope"]["services"] == ["s3"]

    # Simulate a crashed worker leaving a scan stuck in 'running' beyond timeout
    scan_uuid = uuid.UUID(scan_resp.json()["id"])
    with db_factory() as db:
        scan_row = db.get(Scan, scan_uuid)
        assert scan_row is not None
        scan_row.status = "running"
        scan_row.started_at = datetime.now(timezone.utc) - timedelta(hours=2)
        db.commit()

        recovered = recover_stale_scans(db, max_age_seconds=300)
        assert recovered == 1

    # Account lock is now released and pagination/status filtering work
    assert (
        client.get("/api/scans?status=failed&limit=10&offset=0", headers=headers).json()[0]["id"]
        == str(scan_uuid)
    )
    assert (
        client.post("/api/scans", headers=headers, json={"aws_account_id": account_id}).status_code
        == 201
    )
