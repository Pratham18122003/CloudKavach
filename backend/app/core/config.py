"""Application settings loaded from environment variables or .env."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[3]
_DEFAULT_DEV_SECRET = "dev-only-change-this-secret-key-before-production-use"
_IS_VERCEL = bool(os.environ.get("VERCEL"))
_DEFAULT_OUTPUT_ROOT = Path("/tmp/cloudkavach") if _IS_VERCEL else PROJECT_ROOT


class Settings(BaseSettings):
    """Runtime settings for the CloudKavach API and scan worker."""

    app_name: str = "CloudKavach API"
    app_env: str = "development"
    secret_key: str = _DEFAULT_DEV_SECRET
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = "cloudkavach"
    access_token_expire_minutes: int = 60

    database_url: str = "postgresql+psycopg://cloudguard:cloudguard@localhost:5432/cloudguard"

    prowler_bin: str = str(PROJECT_ROOT / "prowler-venv" / "Scripts" / "prowler.exe")
    prowler_output_dir: str = str(_DEFAULT_OUTPUT_ROOT / "scans_output")
    prowler_custom_checks_dir: str = str(PROJECT_ROOT / "custom_checks")
    reports_output_dir: str = str(_DEFAULT_OUTPUT_ROOT / "reports_output")
    prowler_timeout_seconds: int = 600
    prowler_max_output_bytes: int = 50 * 1024 * 1024

    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @model_validator(mode="after")
    def normalize_database_url(self) -> Settings:
        if self.database_url.startswith("postgres://"):
            self.database_url = "postgresql+psycopg://" + self.database_url[len("postgres://") :]
        elif self.database_url.startswith("postgresql://"):
            self.database_url = "postgresql+psycopg://" + self.database_url[len("postgresql://") :]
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
