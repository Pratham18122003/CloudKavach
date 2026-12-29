"""Tests for Alembic migrations, database schema, security settings, and FastAPI auth."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

import jwt
import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import Settings, get_settings
from app.core.security import create_access_token, decode_access_token
from app.db.init_db import HEAD_ALEMBIC_REVISION, ensure_database_schema, reset_schema_cache
from app.db.session import enable_sqlite_foreign_keys, get_db
from app.main import create_app
from app.models import User

BACKEND_DIR = Path(__file__).resolve().parents[1]


def _make_alembic_config(db_url: str) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)
    cfg.attributes["skip_settings_url"] = True
    return cfg


@pytest.fixture()
def db_session(tmp_path: Path) -> Generator[Session, None, None]:
    db_file = tmp_path / "test_cloudguard.db"
    db_url = f"sqlite:///{db_file}"

    # Build schema through Alembic so tests verify the real migration path.
    command.upgrade(_make_alembic_config(db_url), "head")

    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    enable_sqlite_foreign_keys(engine)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture()
def client(db_session: Session) -> Generator[TestClient, None, None]:
    app = create_app()

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as test_client:
        yield test_client


def test_alembic_creates_expected_tables_indexes_and_downgrades(tmp_path: Path) -> None:
    db_file = tmp_path / "migration_check.db"
    db_url = f"sqlite:///{db_file}"
    cfg = _make_alembic_config(db_url)

    command.upgrade(cfg, "head")
    engine = create_engine(db_url)
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    assert {"users", "aws_accounts", "scans", "findings", "reports"}.issubset(tables)

    scan_indexes = {idx["name"] for idx in inspector.get_indexes("scans")}
    finding_indexes = {idx["name"] for idx in inspector.get_indexes("findings")}
    assert {"ix_scans_account_status", "ix_scans_user_created"}.issubset(scan_indexes)
    assert {"ix_findings_scan_status_severity", "ix_findings_account_fp_created"}.issubset(
        finding_indexes
    )

    command.downgrade(cfg, "base")
    tables_after_downgrade = set(inspect(engine).get_table_names())
    assert {"users", "aws_accounts", "scans", "findings", "reports"}.isdisjoint(
        tables_after_downgrade
    )
    engine.dispose()


def test_alembic_offline_postgresql_sql_generation() -> None:
    cfg = _make_alembic_config("postgresql+psycopg://cloudguard:cloudguard@localhost:5432/cloudguard")
    command.upgrade(cfg, "head", sql=True)


def test_health_endpoint_ok_and_db_failure() -> None:
    app = create_app()

    class _HealthySession:
        def execute(self, _stmt: object) -> None:
            return None

    class _BrokenSession:
        def execute(self, _stmt: object) -> None:
            raise OperationalError("SELECT 1", {}, Exception("db down"))

    app.dependency_overrides[get_db] = lambda: _HealthySession()
    with TestClient(app) as healthy_client:
        resp = healthy_client.get("/api/health")
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok", "service": "cloudkavach-api", "database": "ok"}

    app.dependency_overrides[get_db] = lambda: _BrokenSession()
    with TestClient(app) as broken_client:
        resp = broken_client.get("/api/health")
        assert resp.status_code == 503


def test_settings_secret_key_guards() -> None:
    with pytest.raises(ValueError, match="at least 32"):
        Settings(secret_key="too-short")

    with pytest.raises(ValueError, match="overridden"):
        Settings(app_env="production")

    assert (
        Settings(database_url="postgres://user:pass@host:5432/cloudkavach").database_url
        == "postgresql+psycopg://user:pass@host:5432/cloudkavach"
    )
    assert (
        Settings(database_url="postgresql://user:pass@host:5432/cloudkavach").database_url
        == "postgresql+psycopg://user:pass@host:5432/cloudkavach"
    )
    assert (
        Settings(
            database_url="postgresql://user:pass@host:5432/cloudkavach?sslmode=require&pgbouncer=true&connection_limit=5"
        ).database_url
        == "postgresql+psycopg://user:pass@host:5432/cloudkavach?sslmode=require"
    )


def test_vercel_postgres_alias_fallback_and_health_hint(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.setenv("POSTGRES_URL", "postgres://neon:secret@ep-demo.aws.neon.tech/neondb?sslmode=require")
    get_settings.cache_clear()
    try:
        settings = Settings()
        assert settings.database_url == (
            "postgresql+psycopg://neon:secret@ep-demo.aws.neon.tech/neondb?sslmode=require"
        )
    finally:
        monkeypatch.delenv("POSTGRES_URL", raising=False)
        get_settings.cache_clear()

    # When only localhost is configured on Vercel, /api/health returns a clear diagnostic hint
    class _BrokenSession:
        def execute(self, _stmt: object) -> None:
            raise OperationalError("SELECT 1", {}, Exception("connection refused"))

    app = create_app()
    app.dependency_overrides[get_db] = lambda: _BrokenSession()
    try:
        with TestClient(app) as client:
            resp = client.get("/api/health")
            assert resp.status_code == 503
            assert "Neon Postgres" in resp.json()["detail"]
    finally:
        get_settings.cache_clear()


def test_ensure_database_schema_bootstraps_empty_db_and_aligns_alembic(tmp_path: Path) -> None:
    reset_schema_cache()
    db_file = tmp_path / "auto_init.db"
    db_url = f"sqlite:///{db_file}"
    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    try:
        assert ensure_database_schema(engine) is True
        assert ensure_database_schema(engine) is False

        inspector = inspect(engine)
        assert {"users", "aws_accounts", "scans", "findings", "reports", "alembic_version"}.issubset(
            set(inspector.get_table_names())
        )
        with engine.connect() as conn:
            rev = conn.exec_driver_sql("SELECT version_num FROM alembic_version").scalar()
            assert rev == HEAD_ALEMBIC_REVISION

        # Alembic upgrade head remains a clean no-op after bootstrap
        command.upgrade(_make_alembic_config(db_url), "head")

        # Simulate an existing 0002 DB missing finops_report -> ensure_database_schema upgrades it
        legacy_file = tmp_path / "legacy_0002.db"
        legacy_url = f"sqlite:///{legacy_file}"
        command.upgrade(_make_alembic_config(legacy_url), "0002_active_scan_unique_index")
        legacy_engine = create_engine(legacy_url, connect_args={"check_same_thread": False})
        try:
            reset_schema_cache()
            assert ensure_database_schema(legacy_engine) is True
            cols = {c["name"] for c in inspect(legacy_engine).get_columns("scans")}
            assert "finops_report" in cols
            with legacy_engine.connect() as conn:
                rev = conn.exec_driver_sql("SELECT version_num FROM alembic_version").scalar()
                assert rev == HEAD_ALEMBIC_REVISION
        finally:
            legacy_engine.dispose()
    finally:
        reset_schema_cache()
        engine.dispose()


def test_vercel_entrypoint_imports_app() -> None:
    app = create_app()
    with TestClient(app) as root_client:
        resp = root_client.get("/")
        assert resp.status_code == 200
        assert resp.json()["service"] == "cloudkavach-api"


def test_register_password_policy_and_login_flow(
    client: TestClient, db_session: Session
) -> None:
    weak_pw = client.post(
        "/api/auth/register",
        json={
            "email": "weak@example.com",
            "full_name": "Weak Pass",
            "password": "onlylettersnopunc",
        },
    )
    assert weak_pw.status_code == 422

    # 72 UTF-8 byte boundary (multibyte characters exceeding 72 bytes must return 422, not 500)
    over_72_bytes = client.post(
        "/api/auth/register",
        json={
            "email": "bytes@example.com",
            "full_name": "Byte Limit",
            "password": "A1" + ("é" * 40),
        },
    )
    assert over_72_bytes.status_code == 422

    reg_resp = client.post(
        "/api/auth/register",
        json={
            "email": "Student@Example.com",
            "full_name": "  MCA Student  ",
            "password": "StrongPassword123!",
        },
    )
    assert reg_resp.status_code == 201
    body = reg_resp.json()
    assert body["token_type"] == "bearer"
    assert body["user"]["email"] == "student@example.com"
    assert body["user"]["full_name"] == "MCA Student"
    assert "password_hash" not in body["user"]

    decoded = decode_access_token(body["access_token"])
    assert decoded["iss"] == get_settings().jwt_issuer
    assert "jti" in decoded

    stored_user = db_session.scalar(select(User).where(User.email == "student@example.com"))
    assert stored_user is not None
    assert stored_user.password_hash != "StrongPassword123!"

    dup_resp = client.post(
        "/api/auth/register",
        json={
            "email": "student@example.com",
            "full_name": "Duplicate User",
            "password": "AnotherPassword123!",
        },
    )
    assert dup_resp.status_code == 409

    login_resp = client.post(
        "/api/auth/login",
        json={"email": "STUDENT@example.com", "password": "StrongPassword123!"},
    )
    assert login_resp.status_code == 200
    token = login_resp.json()["access_token"]

    me_resp = client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_resp.status_code == 200
    assert me_resp.json()["email"] == "student@example.com"


def test_login_and_auth_guards(client: TestClient, db_session: Session) -> None:
    client.post(
        "/api/auth/register",
        json={
            "email": "alice@example.com",
            "full_name": "Alice",
            "password": "AlicePassword123!",
        },
    )

    assert (
        client.post(
            "/api/auth/login",
            json={"email": "alice@example.com", "password": "WrongPassword1"},
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/auth/login",
            json={"email": "nobody@example.com", "password": "AlicePassword123!"},
        ).status_code
        == 401
    )
    assert client.get("/api/auth/me").status_code == 401
    assert (
        client.get("/api/auth/me", headers={"Authorization": "Bearer tampered.jwt.token"}).status_code
        == 401
    )

    user = db_session.scalar(select(User).where(User.email == "alice@example.com"))
    assert user is not None

    # Token with wrong issuer must be rejected
    settings = get_settings()
    wrong_iss_token = jwt.encode(
        {"sub": str(user.id), "iss": "other-app", "jti": "123", "exp": 9999999999},
        settings.secret_key,
        algorithm=settings.jwt_algorithm,
    )
    assert (
        client.get("/api/auth/me", headers={"Authorization": f"Bearer {wrong_iss_token}"}).status_code
        == 401
    )

    # Deactivated user cannot log in or use an existing token
    token = create_access_token(subject=str(user.id))
    user.is_active = False
    db_session.commit()

    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401
    assert (
        client.post(
            "/api/auth/login",
            json={"email": "alice@example.com", "password": "AlicePassword123!"},
        ).status_code
        == 403
    )
