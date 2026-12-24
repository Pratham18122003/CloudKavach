"""SQLAlchemy declarative base and cross-dialect column types."""

from __future__ import annotations

from sqlalchemy import JSON
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase

# Uses JSONB on PostgreSQL for indexed/native JSON storage and plain JSON on SQLite tests.
JSONType = JSON().with_variant(JSONB(), "postgresql")


class Base(DeclarativeBase):
    """Base class for all CloudGuard ORM models."""
