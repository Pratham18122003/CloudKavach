"""Idempotent database schema initialization for serverless and fresh Postgres deployments."""

from __future__ import annotations

import threading

from sqlalchemy import inspect, text
from sqlalchemy.engine import Engine

from app.db.base import Base
import app.models  # noqa: F401 - register all ORM models on Base.metadata

REQUIRED_TABLES = frozenset({"users", "aws_accounts", "scans", "findings", "reports"})
HEAD_ALEMBIC_REVISION = "0003_scan_finops_report"
_PG_INIT_LOCK_ID = 84729103

_lock = threading.Lock()
_initialized_urls: set[str] = set()


def reset_schema_cache() -> None:
    """Clear the per-process schema initialization cache (used in tests)."""
    with _lock:
        _initialized_urls.clear()


def ensure_database_schema(target_engine: Engine) -> bool:
    """Create missing CloudKavach tables safely if the target database is empty.

    Returns True if schema creation ran, False if the schema was already present.
    """
    cache_key = target_engine.url.render_as_string(hide_password=False)
    with _lock:
        if cache_key in _initialized_urls:
            return False

        created = False
        is_postgres = target_engine.dialect.name == "postgresql"

        with target_engine.connect() as conn:
            if is_postgres:
                conn.execute(text("SELECT pg_advisory_lock(:lock_id)"), {"lock_id": _PG_INIT_LOCK_ID})
                conn.commit()
            try:
                inspector = inspect(conn)
                existing_tables = set(inspector.get_table_names())
                if not REQUIRED_TABLES.issubset(existing_tables):
                    Base.metadata.create_all(bind=conn)
                    if "alembic_version" not in existing_tables:
                        conn.execute(
                            text(
                                "CREATE TABLE IF NOT EXISTS alembic_version "
                                "(version_num VARCHAR(32) NOT NULL PRIMARY KEY)"
                            )
                        )
                        existing_ver = conn.execute(
                            text("SELECT version_num FROM alembic_version LIMIT 1")
                        ).scalar()
                        if existing_ver is None:
                            conn.execute(
                                text("INSERT INTO alembic_version (version_num) VALUES (:rev)"),
                                {"rev": HEAD_ALEMBIC_REVISION},
                            )
                    conn.commit()
                    created = True
                elif "scans" in existing_tables:
                    scan_cols = {col["name"] for col in inspector.get_columns("scans")}
                    if "finops_report" not in scan_cols:
                        col_type = "JSONB" if is_postgres else "JSON"
                        conn.execute(
                            text(f"ALTER TABLE scans ADD COLUMN finops_report {col_type}")
                        )
                        if "alembic_version" in existing_tables:
                            conn.execute(
                                text(
                                    "UPDATE alembic_version SET version_num = :rev "
                                    "WHERE version_num = :prev_rev"
                                ),
                                {
                                    "rev": HEAD_ALEMBIC_REVISION,
                                    "prev_rev": "0002_active_scan_unique_index",
                                },
                            )
                        conn.commit()
                        created = True
            except Exception:
                conn.rollback()
                raise
            finally:
                if is_postgres:
                    if conn.in_transaction():
                        conn.rollback()
                    conn.execute(
                        text("SELECT pg_advisory_unlock(:lock_id)"),
                        {"lock_id": _PG_INIT_LOCK_ID},
                    )
                    conn.commit()

        _initialized_urls.add(cache_key)
        return created
