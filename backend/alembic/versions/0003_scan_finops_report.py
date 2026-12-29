"""Add optional finops_report JSON column to scans table.

Revision ID: 0003_scan_finops_report
Revises: 0002_active_scan_unique_index
Create Date: 2026-12-29
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0003_scan_finops_report"
down_revision: Union[str, Sequence[str], None] = "0002_active_scan_unique_index"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _json_type() -> sa.JSON:
    return sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")


def upgrade() -> None:
    op.add_column("scans", sa.Column("finops_report", _json_type(), nullable=True))


def downgrade() -> None:
    op.drop_column("scans", "finops_report")
