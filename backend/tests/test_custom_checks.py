"""Tests for CloudKavach custom Prowler checks, metadata, and worker --checks-folder integration."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from collections.abc import Generator
from pathlib import Path
from unittest.mock import patch

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings
from app.db.session import enable_sqlite_foreign_keys, get_db
from app.main import create_app
from app.parser import parse_ocsf_file
from app.services.prowler_runner import ProwlerExecutionError, ProwlerRunResult, build_prowler_command, validate_checks_folder
from app.worker.scan_worker import run_once

ROOT_DIR = Path(__file__).resolve().parents[2]
BACKEND_DIR = ROOT_DIR / "backend"
CUSTOM_CHECKS_DIR = ROOT_DIR / "custom_checks"
PROWLER_PYTHON = ROOT_DIR / "prowler-venv" / "Scripts" / "python.exe"
SAMPLE_OCSF_PATH = Path(__file__).parent / "fixtures" / "sample_ocsf.json"

EXPECTED_CHECKS = {
    "sqs_queues_https_in_transit_policy": ("sqs", "high"),
    "sns_topics_https_in_transit_policy": ("sns", "high"),
    "awslambda_function_reserved_concurrency_configured": ("awslambda", "medium"),
}


def _make_alembic_config(db_url: str) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    cfg.attributes["skip_settings_url"] = True
    return cfg


@pytest.fixture()
def db_factory(tmp_path: Path) -> Generator[sessionmaker[Session], None, None]:
    db_file = tmp_path / "phase6_test.db"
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


def test_custom_checks_folder_layout_and_metadata_schema() -> None:
    assert CUSTOM_CHECKS_DIR.is_dir()

    for check_id, (expected_service, expected_severity) in EXPECTED_CHECKS.items():
        check_dir = CUSTOM_CHECKS_DIR / check_id
        assert check_dir.is_dir()
        assert (check_dir / "__init__.py").is_file()
        assert (check_dir / f"{check_id}.py").is_file()

        meta_path = check_dir / f"{check_id}.metadata.json"
        assert meta_path.is_file()
        meta = json.loads(meta_path.read_text(encoding="utf-8"))

        assert meta["Provider"] == "aws"
        assert meta["CheckID"] == check_id
        assert meta["ServiceName"] == expected_service
        assert meta["Severity"] == expected_severity
        assert meta["Remediation"]["Recommendation"]["Text"]


def test_prowler_loads_and_executes_custom_checks_in_prowler_venv() -> None:
    if not PROWLER_PYTHON.is_file():
        pytest.skip("prowler-venv not present")

    script = f"""
import importlib.util
import sys
from types import ModuleType, SimpleNamespace
from unittest.mock import MagicMock

from prowler.lib.check.check import load_custom_checks_metadata

checks_dir = {str(CUSTOM_CHECKS_DIR)!r}
meta_map = load_custom_checks_metadata(checks_dir)
assert sorted(meta_map.keys()) == sorted({list(EXPECTED_CHECKS.keys())!r}), meta_map.keys()

sqs_client = SimpleNamespace(queues=[])
sns_client = SimpleNamespace(topics=[])
awslambda_client = SimpleNamespace(regional_clients={{}}, functions={{}})

def _stub_client_mod(mod_name, attr_name, obj):
    mod = ModuleType(mod_name)
    setattr(mod, attr_name, obj)
    sys.modules[mod_name] = mod

_stub_client_mod("prowler.providers.aws.services.sqs.sqs_client", "sqs_client", sqs_client)
_stub_client_mod("prowler.providers.aws.services.sns.sns_client", "sns_client", sns_client)
_stub_client_mod("prowler.providers.aws.services.awslambda.awslambda_client", "awslambda_client", awslambda_client)

def _load_cls(name):
    path = f"{{checks_dir}}/{{name}}/{{name}}.py"
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return getattr(mod, name)

# 1. SQS HTTPS policy check (PASS full sqs:*, FAIL missing ReceiveMessage, FAIL extra narrowing condition, PASS BoolIfExists+NotAction, FAIL no policy)
sqs_client.queues = [
    SimpleNamespace(
        id="https://sqs.us-east-1.amazonaws.com/111122223333/secure-q",
        name="secure-q",
        arn="arn:aws:sqs:us-east-1:111122223333:secure-q",
        region="us-east-1",
        policy={{
            "Statement": [{{
                "Effect": "Deny",
                "Principal": "*",
                "Action": "sqs:*",
                "Resource": "arn:aws:sqs:us-east-1:111122223333:secure-q",
                "Condition": {{"Bool": {{"aws:SecureTransport": "false"}}}},
            }}]
        }},
    ),
    SimpleNamespace(
        id="https://sqs.us-east-1.amazonaws.com/111122223333/partial-action-q",
        name="partial-action-q",
        arn="arn:aws:sqs:us-east-1:111122223333:partial-action-q",
        region="us-east-1",
        policy={{
            "Statement": [{{
                "Effect": "Deny",
                "Principal": "*",
                "Action": "sqs:SendMessage",
                "Resource": "*",
                "Condition": {{"Bool": {{"aws:SecureTransport": "false"}}}},
            }}]
        }},
    ),
    SimpleNamespace(
        id="https://sqs.us-east-1.amazonaws.com/111122223333/narrowed-cond-q",
        name="narrowed-cond-q",
        arn="arn:aws:sqs:us-east-1:111122223333:narrowed-cond-q",
        region="us-east-1",
        policy={{
            "Statement": [{{
                "Effect": "Deny",
                "Principal": "*",
                "Action": "sqs:*",
                "Resource": "*",
                "Condition": {{
                    "Bool": {{"aws:SecureTransport": "false"}},
                    "StringEquals": {{"aws:SourceVpc": "vpc-123"}},
                }},
            }}]
        }},
    ),
    SimpleNamespace(
        id="https://sqs.us-east-1.amazonaws.com/111122223333/boolifexists-q",
        name="boolifexists-q",
        arn="arn:aws:sqs:us-east-1:111122223333:boolifexists-q",
        region="us-east-1",
        policy={{
            "Statement": [{{
                "Effect": "Deny",
                "Principal": "*",
                "NotAction": "sqs:GetQueueUrl",
                "Resource": "*",
                "Condition": {{"BoolIfExists": {{"aws:SecureTransport": "false"}}}},
            }}]
        }},
    ),
    SimpleNamespace(
        id="https://sqs.us-east-1.amazonaws.com/111122223333/open-q",
        name="open-q",
        arn="arn:aws:sqs:us-east-1:111122223333:open-q",
        region="us-east-1",
        policy=None,
    ),
]
sqs_cls = _load_cls("sqs_queues_https_in_transit_policy")
sqs_res = sqs_cls().execute()
assert [r.status for r in sqs_res] == ["PASS", "FAIL", "FAIL", "PASS", "FAIL"], [r.status for r in sqs_res]

# 2. SNS HTTPS policy check (PASS sns:*, FAIL missing sns:Subscribe)
sns_client.topics = [
    SimpleNamespace(
        name="secure-topic",
        arn="arn:aws:sns:us-east-1:111122223333:secure-topic",
        region="us-east-1",
        policy={{
            "Statement": [{{
                "Effect": "Deny",
                "Principal": {{"AWS": "*"}},
                "Action": "sns:*",
                "Resource": "*",
                "Condition": {{"Bool": {{"aws:securetransport": False}}}},
            }}]
        }},
    ),
    SimpleNamespace(
        name="partial-topic",
        arn="arn:aws:sns:us-east-1:111122223333:partial-topic",
        region="us-east-1",
        policy={{
            "Statement": [{{
                "Effect": "Deny",
                "Principal": "*",
                "Action": "sns:Publish",
                "Resource": "*",
                "Condition": {{"Bool": {{"aws:SecureTransport": "false"}}}},
            }}]
        }},
    ),
]
sns_cls = _load_cls("sns_topics_https_in_transit_policy")
sns_res = sns_cls().execute()
assert [r.status for r in sns_res] == ["PASS", "FAIL"], [r.status for r in sns_res]

# 3. Lambda reserved concurrency check (parallel ThreadPoolExecutor + graceful error skip + deterministic ordering)
mock_lambda = MagicMock()
def _mock_concurrency(FunctionName):
    if FunctionName == "fn-a-capped":
        return {{"ReservedConcurrentExecutions": 50}}
    if FunctionName == "fn-b-error":
        raise RuntimeError("AccessDeniedException")
    return {{}}

mock_lambda.get_function_concurrency.side_effect = _mock_concurrency
awslambda_client.regional_clients = {{"us-east-1": mock_lambda}}
awslambda_client.functions = {{
    "fn-c-uncapped": SimpleNamespace(name="fn-c-uncapped", arn="arn:aws:lambda:us-east-1:111122223333:function:fn-c-uncapped", region="us-east-1"),
    "fn-b-error": SimpleNamespace(name="fn-b-error", arn="arn:aws:lambda:us-east-1:111122223333:function:fn-b-error", region="us-east-1"),
    "fn-a-capped": SimpleNamespace(name="fn-a-capped", arn="arn:aws:lambda:us-east-1:111122223333:function:fn-a-capped", region="us-east-1"),
}}
lam_cls = _load_cls("awslambda_function_reserved_concurrency_configured")
lam_res = lam_cls().execute()
assert [(r.resource_id, r.status) for r in lam_res] == [("fn-a-capped", "PASS"), ("fn-c-uncapped", "FAIL")], lam_res
print("PROWLER_CUSTOM_CHECKS_OK")
"""
    proc = subprocess.run(
        [str(PROWLER_PYTHON), "-c", script],
        shell=False,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert proc.returncode == 0, f"stderr: {proc.stderr}\nstdout: {proc.stdout}"
    assert "PROWLER_CUSTOM_CHECKS_OK" in proc.stdout


def test_worker_passes_checks_folder_when_enabled(
    client: TestClient, db_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    cmd = build_prowler_command(
        prowler_bin="prowler.exe",
        auth_type="profile",
        profile_name="readonly",
        role_arn=None,
        external_id=None,
        output_dir=tmp_path,
        output_filename="scan_custom",
        checks_folder=CUSTOM_CHECKS_DIR,
    )
    assert "--checks-folder" in cmd
    assert str(CUSTOM_CHECKS_DIR.resolve()) in cmd

    reg = client.post(
        "/api/auth/register",
        json={
            "email": "custom@example.com",
            "full_name": "Custom Checker",
            "password": "StrongPassword123!",
        },
    )
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}
    acc = client.post(
        "/api/accounts",
        headers=headers,
        json={
            "label": "Custom Check Account",
            "auth_type": "profile",
            "profile_name": "custom-ro",
            "default_region": "us-east-1",
        },
    ).json()

    parsed = parse_ocsf_file(SAMPLE_OCSF_PATH)
    out = tmp_path / "sample.ocsf.json"
    shutil.copyfile(SAMPLE_OCSF_PATH, out)

    observed_folders: list[Path | None] = []

    def _capture_runner(**kwargs: object) -> ProwlerRunResult:
        observed_folders.append(kwargs.get("checks_folder"))  # type: ignore[arg-type]
        return ProwlerRunResult(exit_code=3, output_file=out, parsed=parsed)

    # Default include_custom_checks=True passes custom_checks dir
    client.post("/api/scans", headers=headers, json={"aws_account_id": acc["id"]})
    run_once(session_factory=db_factory, runner=_capture_runner)
    assert observed_folders[-1] == CUSTOM_CHECKS_DIR.resolve()

    # include_custom_checks=False omits checks_folder
    client.post(
        "/api/scans",
        headers=headers,
        json={"aws_account_id": acc["id"], "scope": {"include_custom_checks": False}},
    )
    run_once(session_factory=db_factory, runner=_capture_runner)
    assert observed_folders[-1] is None


def test_custom_checks_catalog_api_and_fail_fast_validation(
    client: TestClient, tmp_path: Path
) -> None:
    assert client.get("/api/checks/custom").status_code == 401

    reg = client.post(
        "/api/auth/register",
        json={
            "email": "catalog@example.com",
            "full_name": "Catalog Viewer",
            "password": "StrongPassword123!",
        },
    )
    headers = {"Authorization": f"Bearer {reg.json()['access_token']}"}
    resp = client.get("/api/checks/custom", headers=headers)
    assert resp.status_code == 200
    items = resp.json()
    assert len(items) == 3
    assert {item["check_id"] for item in items} == set(EXPECTED_CHECKS.keys())

    # Fail-fast validation catches incomplete custom check folders
    bad_dir = tmp_path / "broken_checks"
    (bad_dir / "incomplete_check").mkdir(parents=True)
    with pytest.raises(ProwlerExecutionError, match="missing incomplete_check.py"):
        validate_checks_folder(bad_dir)
