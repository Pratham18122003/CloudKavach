"""JSON-OCSF parser for Prowler v5+ Detection Finding outputs."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, ValidationError

DEFAULT_MAX_OUTPUT_BYTES = 50 * 1024 * 1024  # 50 MiB limit for scan output files
EVALUABLE_SEVERITIES = frozenset({"critical", "high", "medium", "low"})
KNOWN_STATUS_CODES = frozenset({"PASS", "FAIL", "MANUAL", "MUTED"})


class OCSFParseError(Exception):
    """Raised when Prowler JSON-OCSF output cannot be parsed or validated."""


class OCSFOutputTooLargeError(OCSFParseError):
    """Raised when the JSON-OCSF output file exceeds the configured size limit."""


class ParsedFinding(BaseModel):
    """Normalized Prowler finding extracted from OCSF Detection Finding JSON."""

    check_id: str = Field(min_length=1)
    finding_uid: str = Field(min_length=1)
    title: str = Field(min_length=1)
    description: str | None = None
    severity: str
    status_code: str
    status: str | None = None
    is_muted: bool = False
    is_evaluable: bool = True
    status_detail: str | None = None
    risk_details: str | None = None
    remediation_desc: str | None = None
    remediation_references: list[str] = Field(default_factory=list)
    account_id: str = Field(min_length=1)
    account_name: str | None = None
    provider: str = "aws"
    region: str = "global"
    service: str = "unknown"
    resource_id: str = Field(min_length=1)
    resource_name: str | None = None
    resource_type: str | None = None
    resource_tags: list[str] = Field(default_factory=list)
    compliance: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime | None = None
    fingerprint: str = Field(min_length=64, max_length=64)


class ParsedScanResult(BaseModel):
    """Aggregated result of parsing a Prowler JSON-OCSF output file."""

    findings: list[ParsedFinding] = Field(default_factory=list)
    total_records: int = 0
    counts_by_status: dict[str, int] = Field(default_factory=dict)
    counts_by_severity: dict[str, int] = Field(default_factory=dict)
    account_ids: list[str] = Field(default_factory=list)
    prowler_scan_id: str | None = None


def compute_finding_fingerprint(
    *, account_id: str, check_id: str, resource_id: str, region: str
) -> str:
    """Return a deterministic SHA-256 fingerprint for matching findings across scans."""
    raw_key = f"{account_id}\x1f{check_id}\x1f{resource_id}\x1f{region}"
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _parse_timestamp(record: dict[str, Any], finding_info: dict[str, Any]) -> datetime | None:
    dt_value = finding_info.get("created_time_dt") or record.get("time_dt")
    if isinstance(dt_value, str) and dt_value.strip():
        normalized = dt_value.strip().replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(normalized)
            if parsed.tzinfo is None:
                return parsed.replace(tzinfo=timezone.utc)
            return parsed
        except ValueError:
            pass

    epoch_value = finding_info.get("created_time") or record.get("time")
    if isinstance(epoch_value, (int, float)):
        try:
            return datetime.fromtimestamp(epoch_value, tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    return None


def _normalize_severity(raw_severity: Any) -> str:
    if not isinstance(raw_severity, str) or not raw_severity.strip():
        return "Unknown"
    cleaned = raw_severity.strip()
    canonical = cleaned.capitalize()
    if canonical in {"Critical", "High", "Medium", "Low", "Informational", "Unknown"}:
        return canonical
    return cleaned


def _extract_primary_resource(record: dict[str, Any]) -> dict[str, Any]:
    resources = record.get("resources")
    if isinstance(resources, list) and resources and isinstance(resources[0], dict):
        return resources[0]
    return {}


def parse_ocsf_record(record: dict[str, Any], index: int = 0) -> ParsedFinding:
    """Parse and validate a single OCSF Detection Finding object from Prowler."""
    if not isinstance(record, dict):
        raise OCSFParseError(f"Record at index {index} must be a JSON object.")

    metadata = record.get("metadata")
    if not isinstance(metadata, dict):
        raise OCSFParseError(f"Record at index {index} is missing 'metadata' object.")

    finding_info = record.get("finding_info")
    if not isinstance(finding_info, dict):
        raise OCSFParseError(f"Record at index {index} is missing 'finding_info' object.")

    analytic = finding_info.get("analytic") if isinstance(finding_info.get("analytic"), dict) else {}
    check_id = (metadata.get("event_code") or analytic.get("uid") or "").strip()
    if not check_id:
        raise OCSFParseError(
            f"Record at index {index} is missing Prowler check ID ('metadata.event_code')."
        )

    finding_uid = str(finding_info.get("uid") or "").strip()
    title = str(finding_info.get("title") or "").strip()
    if not finding_uid or not title:
        raise OCSFParseError(
            f"Record at index {index} ({check_id}) is missing 'finding_info.uid' or 'finding_info.title'."
        )

    raw_status_code = str(record.get("status_code") or "").strip().upper()
    if raw_status_code not in KNOWN_STATUS_CODES:
        raise OCSFParseError(
            f"Record at index {index} ({check_id}) has unsupported status_code: {raw_status_code!r}"
        )

    ocsf_status = str(record.get("status")).strip() if record.get("status") is not None else None
    is_muted = (
        raw_status_code == "MUTED"
        or (ocsf_status is not None and ocsf_status.lower() == "suppressed")
        or record.get("status_id") == 3
    )

    severity = _normalize_severity(record.get("severity"))
    is_evaluable = (
        not is_muted
        and raw_status_code in {"PASS", "FAIL"}
        and severity.lower() in EVALUABLE_SEVERITIES
    )

    cloud = record.get("cloud") if isinstance(record.get("cloud"), dict) else {}
    account = cloud.get("account") if isinstance(cloud.get("account"), dict) else {}
    unmapped = record.get("unmapped") if isinstance(record.get("unmapped"), dict) else {}
    remediation = record.get("remediation") if isinstance(record.get("remediation"), dict) else {}
    primary_resource = _extract_primary_resource(record)
    group = primary_resource.get("group") if isinstance(primary_resource.get("group"), dict) else {}

    account_id = str(account.get("uid") or unmapped.get("provider_uid") or "").strip()
    if not account_id:
        raise OCSFParseError(
            f"Record at index {index} ({check_id}) is missing AWS account ID ('cloud.account.uid')."
        )

    region = str(primary_resource.get("region") or cloud.get("region") or "global").strip() or "global"
    service = str(group.get("name") or "unknown").strip().lower() or "unknown"
    resource_id = str(
        primary_resource.get("uid")
        or primary_resource.get("name")
        or finding_info.get("name")
        or account_id
    ).strip()

    raw_refs = remediation.get("references")
    remediation_references = (
        [str(ref) for ref in raw_refs if isinstance(ref, str) and ref.strip()]
        if isinstance(raw_refs, list)
        else []
    )

    raw_tags = primary_resource.get("labels")
    resource_tags = (
        [str(tag) for tag in raw_tags if isinstance(tag, str) and tag.strip()]
        if isinstance(raw_tags, list)
        else []
    )

    compliance = unmapped.get("compliance") if isinstance(unmapped.get("compliance"), dict) else {}

    fingerprint = compute_finding_fingerprint(
        account_id=account_id,
        check_id=check_id,
        resource_id=resource_id,
        region=region,
    )

    try:
        return ParsedFinding(
            check_id=check_id,
            finding_uid=finding_uid,
            title=title,
            description=finding_info.get("desc"),
            severity=severity,
            status_code=raw_status_code,
            status=ocsf_status,
            is_muted=is_muted,
            is_evaluable=is_evaluable,
            status_detail=record.get("status_detail") or record.get("message"),
            risk_details=record.get("risk_details"),
            remediation_desc=remediation.get("desc"),
            remediation_references=remediation_references,
            account_id=account_id,
            account_name=account.get("name"),
            provider=str(cloud.get("provider") or unmapped.get("provider") or "aws"),
            region=region,
            service=service,
            resource_id=resource_id,
            resource_name=primary_resource.get("name"),
            resource_type=primary_resource.get("type"),
            resource_tags=resource_tags,
            compliance=compliance,
            created_at=_parse_timestamp(record, finding_info),
            fingerprint=fingerprint,
        )
    except ValidationError as exc:
        raise OCSFParseError(f"Validation failed at record {index} ({check_id}): {exc}") from exc


def _load_ocsf_records(raw_text: str) -> list[dict[str, Any]]:
    stripped = raw_text.strip()
    if not stripped:
        return []

    if stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise OCSFParseError(f"Malformed JSON array in OCSF output: {exc}") from exc
        if not isinstance(loaded, list):
            raise OCSFParseError("Expected top-level JSON array in OCSF output.")
        return loaded

    if stripped.startswith("{"):
        # Support either a single DetectionFinding JSON object or NDJSON / JSON-lines.
        try:
            single = json.loads(stripped)
            if isinstance(single, dict):
                return [single]
        except json.JSONDecodeError:
            pass

        records: list[dict[str, Any]] = []
        for line_no, line in enumerate(stripped.splitlines(), start=1):
            line_stripped = line.strip()
            if not line_stripped:
                continue
            try:
                item = json.loads(line_stripped)
            except json.JSONDecodeError as exc:
                raise OCSFParseError(
                    f"Malformed JSON line {line_no} in OCSF output: {exc}"
                ) from exc
            if not isinstance(item, dict):
                raise OCSFParseError(f"Line {line_no} in OCSF output must be a JSON object.")
            records.append(item)
        return records

    raise OCSFParseError("OCSF output must be a JSON array, JSON object, or JSON-lines.")


def _parse_records(records: Iterable[Any]) -> ParsedScanResult:
    findings: list[ParsedFinding] = []
    counts_by_status: dict[str, int] = {}
    counts_by_severity: dict[str, int] = {}
    account_ids_seen: dict[str, None] = {}
    prowler_scan_id: str | None = None

    for idx, record in enumerate(records):
        parsed = parse_ocsf_record(record, index=idx)
        findings.append(parsed)

        effective_status = "MUTED" if parsed.is_muted else parsed.status_code
        counts_by_status[effective_status] = counts_by_status.get(effective_status, 0) + 1
        counts_by_severity[parsed.severity] = counts_by_severity.get(parsed.severity, 0) + 1
        account_ids_seen[parsed.account_id] = None

        if prowler_scan_id is None and isinstance(record.get("unmapped"), dict):
            raw_scan_id = record["unmapped"].get("scan_id")
            if isinstance(raw_scan_id, str) and raw_scan_id.strip():
                prowler_scan_id = raw_scan_id.strip()

    return ParsedScanResult(
        findings=findings,
        total_records=len(findings),
        counts_by_status=counts_by_status,
        counts_by_severity=counts_by_severity,
        account_ids=list(account_ids_seen.keys()),
        prowler_scan_id=prowler_scan_id,
    )


def parse_ocsf_text(raw_text: str) -> ParsedScanResult:
    """Parse raw Prowler JSON-OCSF text into a structured ParsedScanResult."""
    return _parse_records(_load_ocsf_records(raw_text))


def _iter_ndjson_stream(path: Path) -> Iterable[dict[str, Any]]:
    """Stream JSON-lines one object at a time without duplicating file text in memory."""
    with path.open("r", encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                item = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise OCSFParseError(
                    f"Malformed JSON line {line_no} in OCSF output: {exc}"
                ) from exc
            if not isinstance(item, dict):
                raise OCSFParseError(f"Line {line_no} in OCSF output must be a JSON object.")
            yield item


def parse_ocsf_file(
    file_path: str | Path,
    *,
    max_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
) -> ParsedScanResult:
    """Read and parse a Prowler JSON-OCSF file while enforcing an output size limit."""
    path = Path(file_path)
    if not path.is_file():
        raise OCSFParseError(f"OCSF output file not found: {path}")

    file_size = path.stat().st_size
    if file_size > max_bytes:
        raise OCSFOutputTooLargeError(
            f"OCSF output file size ({file_size} bytes) exceeds limit ({max_bytes} bytes)."
        )

    # Stream NDJSON files when line 1 is already a complete JSON object and more lines follow.
    with path.open("r", encoding="utf-8") as fh:
        first_non_empty = ""
        for line in fh:
            candidate = line.strip()
            if candidate:
                first_non_empty = candidate
                break
        if not first_non_empty:
            return ParsedScanResult()
        if first_non_empty.startswith("{"):
            try:
                json.loads(first_non_empty)
                is_single_line_obj = True
            except json.JSONDecodeError:
                is_single_line_obj = False
            if is_single_line_obj:
                has_more = any(line.strip() for line in fh)
                if has_more:
                    return _parse_records(_iter_ndjson_stream(path))

    raw_text = path.read_text(encoding="utf-8")
    return parse_ocsf_text(raw_text)
