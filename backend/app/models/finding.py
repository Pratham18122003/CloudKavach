"""Finding ORM model."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, Index, String, Text, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, JSONType

if TYPE_CHECKING:
    from app.models.aws_account import AWSAccount
    from app.models.scan import Scan


class Finding(Base):
    """Parsed Prowler finding persisted per scan with workflow status tracking."""

    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint(
            "workflow_status IN ('open', 'in_progress', 'resolved', 'accepted_risk')",
            name="ck_findings_workflow_status",
        ),
        Index("ix_findings_scan_status_severity", "scan_id", "status_code", "severity"),
        Index("ix_findings_account_fp_created", "aws_account_id", "fingerprint", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scans.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    aws_account_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("aws_accounts.id", ondelete="CASCADE"),
        index=True,
        nullable=False,
    )
    fingerprint: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    check_id: Mapped[str] = mapped_column(String(255), index=True, nullable=False)
    finding_uid: Mapped[str] = mapped_column(String(512), nullable=False)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    status_code: Mapped[str] = mapped_column(String(20), index=True, nullable=False)
    is_muted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_evaluable: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    workflow_status: Mapped[str] = mapped_column(
        String(20), default="open", index=True, nullable=False
    )
    status_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_details: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation_desc: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation_references: Mapped[list[str]] = mapped_column(
        JSONType, default=list, nullable=False
    )
    service: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    region: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    resource_id: Mapped[str] = mapped_column(String(512), nullable=False)
    resource_name: Mapped[str | None] = mapped_column(String(512), nullable=True)
    resource_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    compliance: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    scan: Mapped[Scan] = relationship(back_populates="findings")
    aws_account: Mapped[AWSAccount] = relationship(back_populates="findings")
