"""SQLAlchemy engine and FastAPI session dependency."""

from __future__ import annotations

import os
from collections.abc import Generator
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from app.core.config import get_settings
from app.db.init_db import ensure_database_schema

settings = get_settings()
_is_sqlite = settings.database_url.startswith("sqlite")
_is_serverless = bool(os.environ.get("VERCEL"))

_engine_kwargs: dict[str, Any] = {"pool_pre_ping": True}
if _is_sqlite:
    _engine_kwargs["connect_args"] = {"check_same_thread": False}
else:
    _engine_kwargs["connect_args"] = {"connect_timeout": 5}
    if _is_serverless:
        _engine_kwargs["poolclass"] = NullPool
    else:
        _engine_kwargs["pool_size"] = 10
        _engine_kwargs["max_overflow"] = 20

engine = create_engine(settings.database_url, **_engine_kwargs)


def enable_sqlite_foreign_keys(target_engine: Engine) -> None:
    """Ensure SQLite enforces foreign key constraints and ON DELETE CASCADE like PostgreSQL."""
    if target_engine.dialect.name == "sqlite":

        @event.listens_for(target_engine, "connect")
        def _set_sqlite_pragma(dbapi_connection: Any, _connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()


enable_sqlite_foreign_keys(engine)

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def get_db() -> Generator[Session, None, None]:
    """Ensure schema readiness once and yield a database session per request."""
    ensure_database_schema(engine)
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
