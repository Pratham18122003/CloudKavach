"""Pydantic schemas for custom Prowler checks catalog."""

from __future__ import annotations

from pydantic import BaseModel


class CustomCheckInfo(BaseModel):
    """Metadata summary for a CloudKavach custom Prowler check."""

    check_id: str
    title: str
    service: str
    severity: str
    description: str
    risk: str
    remediation: str
