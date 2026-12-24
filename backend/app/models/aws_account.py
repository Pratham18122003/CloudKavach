"""AWS account configuration ORM model (read-only profile or role ARN only)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

if TYPE_CHECKING:
    from app.models.finding import Finding
    from app.models.scan import Scan
    from app.models.user import User


class AWSAccount(Base):
    """Configured AWS account target using a CLI profile or IAM role ARN + external ID."""

    __tablename__ = "aws_accounts"
    __table_args__ = (
        CheckConstraint("auth_type IN ('profile', 'role_arn')", name="ck_aws_accounts_auth_type"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    label: Mapped[str] = mapped_column(String(120), nullable=False)
    auth_type: Mapped[str] = mapped_column(String(20), nullable=False)
    profile_name: Mapped[str | None] = mapped_column(String(128), nullable=True)
    role_arn: Mapped[str | None] = mapped_column(String(256), nullable=True)
    external_id: Mapped[str | None] = mapped_column(String(256), nullable=True)
    aws_account_id: Mapped[str | None] = mapped_column(String(12), index=True, nullable=True)
    default_region: Mapped[str] = mapped_column(String(32), default="us-east-1", nullable=False)
    last_validated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    user: Mapped[User] = relationship(back_populates="aws_accounts")
    scans: Mapped[list[Scan]] = relationship(
        back_populates="aws_account", cascade="all, delete-orphan"
    )
    findings: Mapped[list[Finding]] = relationship(
        back_populates="aws_account", cascade="all, delete-orphan"
    )
