"""Custom Prowler checks catalog routes (/api/checks/custom)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

from fastapi import APIRouter, Depends

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.models.user import User
from app.schemas.check import CustomCheckInfo

router = APIRouter(prefix="/checks", tags=["checks"])


@lru_cache(maxsize=8)
def _load_custom_checks_cached(checks_dir_str: str, _mtime_ns: int) -> tuple[CustomCheckInfo, ...]:
    checks_dir = Path(checks_dir_str)
    items: list[CustomCheckInfo] = []
    for entry in sorted(checks_dir.iterdir(), key=lambda p: p.name):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        meta_path = entry / f"{entry.name}.metadata.json"
        if not meta_path.is_file():
            continue
        try:
            raw = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue

        remediation_text = (
            raw.get("Remediation", {}).get("Recommendation", {}).get("Text", "")
            if isinstance(raw.get("Remediation"), dict)
            else ""
        )
        items.append(
            CustomCheckInfo(
                check_id=str(raw.get("CheckID") or entry.name),
                title=str(raw.get("CheckTitle") or entry.name),
                service=str(raw.get("ServiceName") or entry.name.split("_")[0]),
                severity=str(raw.get("Severity") or "medium").capitalize(),
                description=str(raw.get("Description") or ""),
                risk=str(raw.get("Risk") or ""),
                remediation=str(remediation_text),
            )
        )
    return tuple(items)


@router.get("/custom", response_model=list[CustomCheckInfo])
def list_custom_checks(_current_user: User = Depends(get_current_user)) -> list[CustomCheckInfo]:
    """Return metadata for CloudKavach's custom Prowler checks from disk."""
    checks_dir = Path(get_settings().prowler_custom_checks_dir).resolve()
    if not checks_dir.is_dir():
        return []
    return list(_load_custom_checks_cached(str(checks_dir), checks_dir.stat().st_mtime_ns))
