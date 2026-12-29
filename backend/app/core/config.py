"""Application settings loaded from environment variables or .env."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_DEV_SECRET = "dev-only-change-this-secret-key-before-production-use"
_DEFAULT_LOCAL_DB_URL = "postgresql+psycopg://cloudguard:cloudguard@localhost:5432/cloudguard"
_IS_VERCEL = bool(os.environ.get("VERCEL"))
_DEFAULT_OUTPUT_ROOT = Path("/tmp/cloudkavach") if _IS_VERCEL else PROJECT_ROOT
_POSTGRES_ENV_ALIASES = (
    "POSTGRES_URL",
    "POSTGRES_PRISMA_URL",
    "POSTGRES_URL_NON_POOLING",
    "NEON_DATABASE_URL",
)
_UNSUPPORTED_PSYCOPG_QUERY_PARAMS = frozenset({"pgbouncer", "connection_limit"})


def is_localhost_database_url(database_url: str) -> bool:
    """Return True when the configured database URL targets a local loopback host."""
    try:
        hostname = (urlsplit(database_url).hostname or "").lower()
    except ValueError:
        return False
    return hostname in {"localhost", "127.0.0.1", "::1", "db"}


def normalize_postgres_url(raw_url: str) -> str:
    """Normalize PostgreSQL URL schemes and strip non-libpq query parameters."""
    url = raw_url.strip()
    if url.startswith("postgres://"):
        url = "postgresql+psycopg://" + url[len("postgres://") :]
    elif url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://") :]

    if not url.startswith("postgresql"):
        return url

    parts = urlsplit(url)
    if not parts.query:
        return url

    filtered_params = [
        (key, value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if key.lower() not in _UNSUPPORTED_PSYCOPG_QUERY_PARAMS
    ]
    cleaned_query = urlencode(filtered_params)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, cleaned_query, parts.fragment))


class Settings(BaseSettings):
    """Runtime settings for the CloudKavach API and scan worker."""

    app_name: str = "CloudKavach API"
    app_env: str = "development"
    secret_key: str = _DEFAULT_DEV_SECRET
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = "cloudkavach"
    access_token_expire_minutes: int = 60

    database_url: str = _DEFAULT_LOCAL_DB_URL

    prowler_bin: str = str(PROJECT_ROOT / "prowler-venv" / "Scripts" / "prowler.exe")
    prowler_output_dir: str = str(_DEFAULT_OUTPUT_ROOT / "scans_output")
    prowler_custom_checks_dir: str = str(PROJECT_ROOT / "custom_checks")
    reports_output_dir: str = str(_DEFAULT_OUTPUT_ROOT / "reports_output")
    prowler_timeout_seconds: int = 600
    prowler_max_output_bytes: int = 50 * 1024 * 1024

    # FinOps defaults (safe offline mock mode supported without AWS credentials)
    finops_default_mode: Literal["off", "mock", "aws"] = "mock"
    finops_snapshot_stale_days: int = 90
    finops_ec2_idle_cpu_threshold: float = 5.0
    finops_ec2_lookback_days: int = 14
    finops_required_tags: list[str] = ["Owner", "Env", "Service"]

    # Opt-in alerting (Slack-compatible webhook)
    alert_enabled: bool = False
    alert_webhook_url: str | None = None
    alert_high_severity_threshold: int = 1
    alert_waste_threshold_usd: float = 25.0
    alert_on_score_drop: bool = True

    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @model_validator(mode="after")
    def normalize_database_url(self) -> Settings:
        # On Vercel or when DATABASE_URL wasn't overridden from localhost, honor Marketplace Postgres vars.
        if not self.database_url.strip() or (
            os.environ.get("VERCEL") and is_localhost_database_url(self.database_url)
        ):
            for env_name in _POSTGRES_ENV_ALIASES:
                candidate = os.environ.get(env_name, "").strip()
                if candidate and not is_localhost_database_url(candidate):
                    self.database_url = candidate
                    break

        self.database_url = normalize_postgres_url(self.database_url)
        return self

    @model_validator(mode="after")
    def validate_secret_key(self) -> Settings:
        if len(self.secret_key) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters long.")
        if self.app_env.lower() not in {"development", "test"} and self.secret_key == _DEFAULT_DEV_SECRET:
            raise ValueError("SECRET_KEY must be overridden outside development/test environments.")
        return self


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
