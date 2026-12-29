"""Sanitized deterministic AWS resource fixtures for offline/mock FinOps demos and tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any


def get_mock_aws_snapshot(
    *,
    region: str = "us-east-1",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Return a sanitized mock AWS resource inventory for offline FinOps evaluation."""
    ref_now = now or datetime.now(timezone.utc)
    return {
        "account_id": "111122223333",
        "region": region,
        "volumes": [
            {
                "VolumeId": "vol-0a1b2c3d4e5f00001",
                "State": "available",
                "VolumeType": "gp2",
                "Size": 200,
                "CreateTime": ref_now - timedelta(days=45),
                "Attachments": [],
                "Tags": [{"Key": "Env", "Value": "dev"}],  # Missing Owner & Service
            },
            {
                "VolumeId": "vol-0a1b2c3d4e5f00002",
                "State": "in-use",
                "VolumeType": "gp2",
                "Size": 500,
                "CreateTime": ref_now - timedelta(days=120),
                "Attachments": [{"InstanceId": "i-0abc1234567890001", "State": "attached"}],
                "Tags": [
                    {"Key": "Owner", "Value": "platform-team"},
                    {"Key": "Env", "Value": "prod"},
                    {"Key": "Service", "Value": "billing-api"},
                ],
            },
            {
                "VolumeId": "vol-0a1b2c3d4e5f00003",
                "State": "in-use",
                "VolumeType": "gp3",
                "Size": 100,
                "CreateTime": ref_now - timedelta(days=15),
                "Attachments": [{"InstanceId": "i-0abc1234567890002", "State": "attached"}],
                "Tags": [
                    {"Key": "Owner", "Value": "secops"},
                    {"Key": "Env", "Value": "prod"},
                    {"Key": "Service", "Value": "cloudkavach"},
                ],
            },
        ],
        "snapshots": [
            {
                "SnapshotId": "snap-0987654321fed0001",
                "VolumeSize": 300,
                "StartTime": ref_now - timedelta(days=140),
                "State": "completed",
                "Description": "Pre-migration manual backup",
                "Tags": [],  # Missing all required tags + stale > 90d
            },
            {
                "SnapshotId": "snap-0987654321fed0002",
                "VolumeSize": 80,
                "StartTime": ref_now - timedelta(days=20),
                "State": "completed",
                "Description": "Recent nightly backup",
                "Tags": [
                    {"Key": "Owner", "Value": "platform-team"},
                    {"Key": "Env", "Value": "prod"},
                    {"Key": "Service", "Value": "postgres"},
                ],
            },
        ],
        "instances": [
            {
                "InstanceId": "i-0abc1234567890001",
                "InstanceType": "m5.large",
                "State": {"Name": "running"},
                "LaunchTime": ref_now - timedelta(days=60),
                "Tags": [
                    {"Key": "Name", "Value": "legacy-batch-runner"},
                    {"Key": "Owner", "Value": "data-eng"},
                    # Missing Env and Service
                ],
                "avg_cpu_percent": 1.8,
            },
            {
                "InstanceId": "i-0abc1234567890002",
                "InstanceType": "t3.medium",
                "State": {"Name": "running"},
                "LaunchTime": ref_now - timedelta(days=30),
                "Tags": [
                    {"Key": "Name", "Value": "api-worker"},
                    {"Key": "Owner", "Value": "secops"},
                    {"Key": "Env", "Value": "prod"},
                    {"Key": "Service", "Value": "cloudkavach"},
                ],
                "avg_cpu_percent": 38.4,
            },
        ],
    }
