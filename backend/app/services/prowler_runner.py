"""Safe Prowler CLI subprocess runner (no shell strings, strict input validation)."""

from __future__ import annotations

import os
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path

from app.core.config import Settings, get_settings
from app.parser import OCSFParseError, ParsedScanResult, parse_ocsf_file
from app.schemas.account import (
    validate_external_id_value,
    validate_profile_name_value,
    validate_region_value,
    validate_role_arn_value,
)
from app.schemas.scan import validate_check_id_value, validate_service_name_value

# Prowler exit code 0 = all checks passed; 3 = checks failed (findings present, NOT a crash).
PROWLER_SUCCESS_EXIT_CODES = frozenset({0, 3})

_ALLOWED_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "AWS_CONFIG_FILE",
    "AWS_SHARED_CREDENTIALS_FILE",
    "AWS_SDK_LOAD_CONFIG",
    "AWS_DEFAULT_REGION",
    "AWS_PROFILE",
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
)


class ProwlerExecutionError(Exception):
    """Raised when Prowler fails to run, times out, or produces unusable output."""


@dataclass(frozen=True)
class ProwlerRunResult:
    exit_code: int
    output_file: Path
    parsed: ParsedScanResult


def build_safe_subprocess_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return a minimal environment for Prowler, stripping app secrets like SECRET_KEY/DATABASE_URL."""
    source = os.environ if base_env is None else base_env
    safe_env = {key: source[key] for key in _ALLOWED_ENV_KEYS if key in source and source[key]}
    safe_env["PYTHONIOENCODING"] = "utf-8"
    return safe_env


def _is_safe_stem(stem: str) -> bool:
    return bool(stem) and all(c.isalnum() or c in {"-", "_"} for c in stem)


def validate_checks_folder(checks_folder: Path) -> Path:
    """Fail fast if a custom checks folder is missing expected Prowler check files."""
    resolved = checks_folder.resolve()
    if not resolved.is_dir():
        raise ProwlerExecutionError(f"Custom checks folder does not exist: {resolved}")

    check_dirs = [entry for entry in resolved.iterdir() if entry.is_dir() and not entry.name.startswith(".")]
    if not check_dirs:
        raise ProwlerExecutionError(f"Custom checks folder contains no check directories: {resolved}")

    for check_dir in check_dirs:
        check_id = check_dir.name
        if not (check_dir / f"{check_id}.py").is_file() or not (check_dir / f"{check_id}.metadata.json").is_file():
            raise ProwlerExecutionError(
                f"Custom check '{check_id}' is missing {check_id}.py or {check_id}.metadata.json."
            )
    return resolved


def build_prowler_command(
    *,
    prowler_bin: str | Path,
    auth_type: str,
    profile_name: str | None,
    role_arn: str | None,
    external_id: str | None,
    output_dir: Path,
    output_filename: str,
    regions: list[str] | None = None,
    services: list[str] | None = None,
    checks: list[str] | None = None,
    checks_folder: Path | None = None,
) -> list[str]:
    """Build an explicit Prowler CLI argument list (never uses shell=True)."""
    if not _is_safe_stem(output_filename):
        raise ProwlerExecutionError("Invalid output filename stem.")

    cmd: list[str] = [
        str(prowler_bin),
        "aws",
        "--output-formats",
        "json-ocsf",
        "--output-directory",
        str(output_dir),
        "--output-filename",
        output_filename,
        "--no-banner",
        "--no-color",
    ]

    if auth_type == "profile":
        if not profile_name:
            raise ProwlerExecutionError("AWS profile_name is required for profile auth.")
        cmd.extend(["--profile", validate_profile_name_value(profile_name)])
    elif auth_type == "role_arn":
        if not role_arn:
            raise ProwlerExecutionError("AWS role_arn is required for role_arn auth.")
        cmd.extend(["--role", validate_role_arn_value(role_arn)])
        if external_id:
            cmd.extend(["--external-id", validate_external_id_value(external_id)])
    else:
        raise ProwlerExecutionError(f"Unsupported auth_type: {auth_type}")

    if regions:
        cmd.append("--region")
        cmd.extend(validate_region_value(r) for r in dict.fromkeys(regions))
    if services:
        cmd.append("--service")
        cmd.extend(validate_service_name_value(s) for s in dict.fromkeys(services))
    if checks:
        cmd.append("--check")
        cmd.extend(validate_check_id_value(c) for c in dict.fromkeys(checks))
    if checks_folder is not None:
        resolved_checks = validate_checks_folder(checks_folder)
        cmd.extend(["--checks-folder", str(resolved_checks)])

    return cmd


def run_prowler_scan(
    *,
    scan_id: uuid.UUID,
    auth_type: str,
    profile_name: str | None = None,
    role_arn: str | None = None,
    external_id: str | None = None,
    regions: list[str] | None = None,
    services: list[str] | None = None,
    checks: list[str] | None = None,
    checks_folder: Path | None = None,
    settings: Settings | None = None,
) -> ProwlerRunResult:
    """Execute Prowler in a subprocess with timeout, minimal env, & output size enforcement."""
    cfg = settings or get_settings()
    prowler_path = Path(cfg.prowler_bin)
    if not prowler_path.is_file():
        raise ProwlerExecutionError(f"Configured Prowler binary not found: {prowler_path}")

    base_output_dir = Path(cfg.prowler_output_dir).resolve()
    output_dir = (base_output_dir / str(scan_id)).resolve()
    if output_dir.parent != base_output_dir:
        raise ProwlerExecutionError("Resolved scan output directory escaped base directory.")

    output_dir.mkdir(parents=True, exist_ok=True)
    output_stem = f"scan_{scan_id.hex}"
    expected_output_file = output_dir / f"{output_stem}.ocsf.json"

    cmd = build_prowler_command(
        prowler_bin=prowler_path,
        auth_type=auth_type,
        profile_name=profile_name,
        role_arn=role_arn,
        external_id=external_id,
        output_dir=output_dir,
        output_filename=output_stem,
        regions=regions,
        services=services,
        checks=checks,
        checks_folder=checks_folder,
    )

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        completed = subprocess.run(
            cmd,
            shell=False,
            env=build_safe_subprocess_env(),
            capture_output=True,
            text=True,
            timeout=cfg.prowler_timeout_seconds,
            check=False,
            creationflags=creationflags,
        )
    except subprocess.TimeoutExpired as exc:
        raise ProwlerExecutionError(
            f"Prowler scan timed out after {cfg.prowler_timeout_seconds} seconds."
        ) from exc
    except OSError as exc:
        raise ProwlerExecutionError(f"Failed to start Prowler subprocess: {exc}") from exc

    if completed.returncode not in PROWLER_SUCCESS_EXIT_CODES:
        stderr_snippet = (completed.stderr or completed.stdout or "").strip()[-400:]
        detail = f"Prowler exited with code {completed.returncode}."
        if stderr_snippet:
            detail = f"{detail} {stderr_snippet}"
        raise ProwlerExecutionError(detail)

    if not expected_output_file.is_file():
        raise ProwlerExecutionError(
            f"Prowler completed (exit {completed.returncode}) without generating expected OCSF file."
        )

    try:
        parsed = parse_ocsf_file(expected_output_file, max_bytes=cfg.prowler_max_output_bytes)
    except OCSFParseError as exc:
        raise ProwlerExecutionError(f"Failed to parse Prowler OCSF output: {exc}") from exc

    return ProwlerRunResult(
        exit_code=completed.returncode,
        output_file=expected_output_file,
        parsed=parsed,
    )
