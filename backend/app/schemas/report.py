"""Pydantic schemas for report generation and retrieval."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


class ReportCreateRequest(BaseModel):
    """Payload to generate a CSV or PDF audit report for a completed scan."""

    scan_id: uuid.UUID
    format: Literal["csv", "pdf"]


class ReportResponse(BaseModel):
    """Metadata for a generated CloudKavach audit report."""

    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scan_id: uuid.UUID
    format: str
    created_at: datetime
