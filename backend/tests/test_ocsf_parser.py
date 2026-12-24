"""Tests for the Prowler JSON-OCSF parser."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.parser import (
    OCSFOutputTooLargeError,
    OCSFParseError,
    compute_finding_fingerprint,
    parse_ocsf_file,
    parse_ocsf_text,
)

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "sample_ocsf.json"


def test_parse_sample_ocsf_fixture() -> None:
    result = parse_ocsf_file(FIXTURE_PATH)

    assert result.total_records == 5
    assert result.account_ids == ["111122223333"]
    assert result.prowler_scan_id == "01941234-5678-7000-8000-000000000001"
    assert result.counts_by_status == {
        "FAIL": 1,
        "PASS": 2,
        "MUTED": 1,
        "MANUAL": 1,
    }
    assert result.counts_by_severity == {
        "Critical": 2,
        "High": 1,
        "Low": 1,
        "Informational": 1,
    }

    s3_finding = result.findings[0]
    assert s3_finding.check_id == "s3_bucket_level_public_access_block"
    assert s3_finding.severity == "Critical"
    assert s3_finding.status_code == "FAIL"
    assert s3_finding.service == "s3"
    assert s3_finding.region == "us-east-1"
    assert s3_finding.resource_id == "arn:aws:s3:::sample-public-logs-bucket"
    assert s3_finding.is_muted is False
    assert s3_finding.is_evaluable is True
    assert s3_finding.remediation_references == [
        "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"
    ]
    assert s3_finding.compliance == {"CIS-3.0": ["2.1.4"]}
    assert s3_finding.created_at is not None


def test_exclusions_for_muted_manual_and_informational() -> None:
    result = parse_ocsf_file(FIXTURE_PATH)
    by_check = {f.check_id: f for f in result.findings}

    # Evaluable PASS and FAIL findings
    assert by_check["s3_bucket_level_public_access_block"].is_evaluable is True
    assert by_check["iam_root_mfa_enabled"].is_evaluable is True

    # Muted (status="Suppressed", status_id=3 even when status_code="FAIL")
    muted = by_check["ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22"]
    assert muted.is_muted is True
    assert muted.is_evaluable is False

    # Manual check excluded from score
    manual = by_check["account_maintain_current_contact_details"]
    assert manual.status_code == "MANUAL"
    assert manual.is_evaluable is False

    # Informational check excluded from score
    info = by_check["cloudtrail_multi_region_enabled"]
    assert info.severity == "Informational"
    assert info.is_evaluable is False


def test_fingerprint_determinism_and_uniqueness() -> None:
    fp1 = compute_finding_fingerprint(
        account_id="111122223333",
        check_id="s3_bucket_level_public_access_block",
        resource_id="arn:aws:s3:::sample-public-logs-bucket",
        region="us-east-1",
    )
    fp2 = compute_finding_fingerprint(
        account_id="111122223333",
        check_id="s3_bucket_level_public_access_block",
        resource_id="arn:aws:s3:::sample-public-logs-bucket",
        region="us-east-1",
    )
    fp_diff_region = compute_finding_fingerprint(
        account_id="111122223333",
        check_id="s3_bucket_level_public_access_block",
        resource_id="arn:aws:s3:::sample-public-logs-bucket",
        region="us-west-2",
    )
    assert fp1 == fp2
    assert len(fp1) == 64
    assert fp1 != fp_diff_region


def test_parse_empty_and_ndjson_variants() -> None:
    assert parse_ocsf_text("").total_records == 0
    assert parse_ocsf_text("[]").total_records == 0

    records = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    ndjson_text = "\n".join(json.dumps(item) for item in records[:2])
    ndjson_result = parse_ocsf_text(ndjson_text)
    assert ndjson_result.total_records == 2

    single_result = parse_ocsf_text(json.dumps(records[0]))
    assert single_result.total_records == 1


def test_parse_ocsf_file_enforces_size_limit(tmp_path: Path) -> None:
    oversized = tmp_path / "large.ocsf.json"
    oversized.write_text(FIXTURE_PATH.read_text(encoding="utf-8"), encoding="utf-8")

    with pytest.raises(OCSFOutputTooLargeError):
        parse_ocsf_file(oversized, max_bytes=128)


def test_parse_ocsf_error_cases(tmp_path: Path) -> None:
    with pytest.raises(OCSFParseError):
        parse_ocsf_file(tmp_path / "missing.ocsf.json")

    with pytest.raises(OCSFParseError):
        parse_ocsf_text("[{broken json")

    with pytest.raises(OCSFParseError):
        parse_ocsf_text(json.dumps([{"metadata": {}, "finding_info": {"uid": "1", "title": "x"}}]))

    invalid_status = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))[0]
    invalid_status["status_code"] = "BOGUS"
    with pytest.raises(OCSFParseError):
        parse_ocsf_text(json.dumps([invalid_status]))


def test_parse_ocsf_file_streams_ndjson_with_exact_parity(tmp_path: Path) -> None:
    records = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    ndjson_file = tmp_path / "streamed.ocsf.json"
    ndjson_file.write_text("\n".join(json.dumps(item) for item in records) + "\n", encoding="utf-8")

    file_result = parse_ocsf_file(ndjson_file)
    text_result = parse_ocsf_text(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert file_result.total_records == text_result.total_records
    assert file_result.counts_by_status == text_result.counts_by_status
    assert file_result.counts_by_severity == text_result.counts_by_severity

    empty_file = tmp_path / "empty.ocsf.json"
    empty_file.write_text("   \n\n", encoding="utf-8")
    assert parse_ocsf_file(empty_file).total_records == 0

    bad_ndjson = tmp_path / "bad_stream.ocsf.json"
    bad_ndjson.write_text(json.dumps(records[0]) + "\n{not valid json\n", encoding="utf-8")
    with pytest.raises(OCSFParseError):
        parse_ocsf_file(bad_ndjson)
