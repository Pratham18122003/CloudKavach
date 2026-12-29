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

    if region == "us-west-2":
        return {
            "account_id": "111122223333",
            "region": "us-west-2",
            "volumes": [
                {
                    "VolumeId": "vol-0w2a1b2c3d4e00011",
                    "AvailabilityZone": "us-west-2a",
                    "State": "available",
                    "VolumeType": "gp2",
                    "Size": 400,
                    "Iops": 1200,
                    "Encrypted": True,
                    "CreateTime": ref_now - timedelta(days=72),
                    "Attachments": [],
                    "Tags": [
                        {"Key": "Name", "Value": "staging-etl-scratch"},
                        {"Key": "Owner", "Value": "data-eng"},
                        # Missing Env & Service
                    ],
                },
                {
                    "VolumeId": "vol-0w2a1b2c3d4e00012",
                    "AvailabilityZone": "us-west-2b",
                    "State": "in-use",
                    "VolumeType": "gp3",
                    "Size": 250,
                    "Iops": 3000,
                    "Encrypted": True,
                    "CreateTime": ref_now - timedelta(days=34),
                    "Attachments": [{"InstanceId": "i-0w2abc12345600011", "State": "attached"}],
                    "Tags": [
                        {"Key": "Name", "Value": "checkout-db-data"},
                        {"Key": "Owner", "Value": "payments"},
                        {"Key": "Env", "Value": "prod"},
                        {"Key": "Service", "Value": "ledger"},
                    ],
                },
            ],
            "snapshots": [
                {
                    "SnapshotId": "snap-0w298765432100011",
                    "VolumeSize": 500,
                    "StartTime": ref_now - timedelta(days=185),
                    "State": "completed",
                    "Encrypted": True,
                    "Description": "Q2 database cutover archive",
                    "Tags": [
                        {"Key": "Owner", "Value": "payments"},
                        {"Key": "Env", "Value": "prod"},
                        {"Key": "Service", "Value": "ledger"},
                    ],
                },
            ],
            "instances": [
                {
                    "InstanceId": "i-0w2abc12345600011",
                    "InstanceType": "r5.large",
                    "AvailabilityZone": "us-west-2b",
                    "State": {"Name": "running"},
                    "LaunchTime": ref_now - timedelta(days=95),
                    "Tags": [
                        {"Key": "Name", "Value": "analytics-cache-standby"},
                        {"Key": "Owner", "Value": "data-eng"},
                        {"Key": "Env", "Value": "staging"},
                        # Missing Service
                    ],
                    "avg_cpu_percent": 2.4,
                },
            ],
        }

    if region == "ap-south-1":
        return {
            "account_id": "111122223333",
            "region": "ap-south-1",
            "volumes": [
                {
                    "VolumeId": "vol-0ap1b2c3d4e00021",
                    "AvailabilityZone": "ap-south-1a",
                    "State": "in-use",
                    "VolumeType": "gp2",
                    "Size": 600,
                    "Iops": 1800,
                    "Encrypted": True,
                    "CreateTime": ref_now - timedelta(days=210),
                    "Attachments": [{"InstanceId": "i-0apabc12345600021", "State": "attached"}],
                    "Tags": [
                        {"Key": "Name", "Value": "mumbai-search-index"},
                        {"Key": "Owner", "Value": "search-core"},
                        {"Key": "Env", "Value": "prod"},
                        {"Key": "Service", "Value": "catalog-search"},
                    ],
                },
            ],
            "snapshots": [
                {
                    "SnapshotId": "snap-0ap98765432100021",
                    "VolumeSize": 220,
                    "StartTime": ref_now - timedelta(days=112),
                    "State": "completed",
                    "Encrypted": False,
                    "Description": "Temporary pre-upgrade snapshot",
                    "Tags": [{"Key": "Env", "Value": "staging"}],
                },
            ],
            "instances": [
                {
                    "InstanceId": "i-0apabc12345600021",
                    "InstanceType": "c5.large",
                    "AvailabilityZone": "ap-south-1a",
                    "State": {"Name": "running"},
                    "LaunchTime": ref_now - timedelta(days=48),
                    "Tags": [
                        {"Key": "Name", "Value": "mumbai-search-worker"},
                        {"Key": "Owner", "Value": "search-core"},
                        {"Key": "Env", "Value": "prod"},
                        {"Key": "Service", "Value": "catalog-search"},
                    ],
                    "avg_cpu_percent": 3.1,
                },
            ],
        }

    # Default us-east-1 (or deterministic regional template preserving unit test invariants)
    prefix = "0a" if region == "us-east-1" else "0r"
    return {
        "account_id": "111122223333",
        "region": region,
        "volumes": [
            {
                "VolumeId": f"vol-{prefix}1b2c3d4e5f00001",
                "AvailabilityZone": f"{region}a",
                "State": "available",
                "VolumeType": "gp2",
                "Size": 200,
                "Iops": 600,
                "Encrypted": False,
                "CreateTime": ref_now - timedelta(days=45),
                "Attachments": [],
                "Tags": [{"Key": "Env", "Value": "dev"}],  # Missing Owner & Service
            },
            {
                "VolumeId": f"vol-{prefix}1b2c3d4e5f00002",
                "AvailabilityZone": f"{region}b",
                "State": "in-use",
                "VolumeType": "gp2",
                "Size": 500,
                "Iops": 1500,
                "Encrypted": True,
                "CreateTime": ref_now - timedelta(days=120),
                "Attachments": [{"InstanceId": f"i-{prefix}bc1234567890001", "State": "attached"}],
                "Tags": [
                    {"Key": "Name", "Value": "billing-api-wal"},
                    {"Key": "Owner", "Value": "platform-team"},
                    {"Key": "Env", "Value": "prod"},
                    {"Key": "Service", "Value": "billing-api"},
                ],
            },
            {
                "VolumeId": f"vol-{prefix}1b2c3d4e5f00003",
                "AvailabilityZone": f"{region}c",
                "State": "in-use",
                "VolumeType": "gp3",
                "Size": 100,
                "Iops": 3000,
                "Encrypted": True,
                "CreateTime": ref_now - timedelta(days=15),
                "Attachments": [{"InstanceId": f"i-{prefix}bc1234567890002", "State": "attached"}],
                "Tags": [
                    {"Key": "Name", "Value": "cloudkavach-state"},
                    {"Key": "Owner", "Value": "secops"},
                    {"Key": "Env", "Value": "prod"},
                    {"Key": "Service", "Value": "cloudkavach"},
                ],
            },
        ],
        "snapshots": [
            {
                "SnapshotId": f"snap-{prefix}987654321fed0001",
                "VolumeSize": 300,
                "StartTime": ref_now - timedelta(days=140),
                "State": "completed",
                "Encrypted": False,
                "Description": "Pre-migration manual backup",
                "Tags": [],  # Missing all required tags + stale > 90d
            },
            {
                "SnapshotId": f"snap-{prefix}987654321fed0002",
                "VolumeSize": 80,
                "StartTime": ref_now - timedelta(days=20),
                "State": "completed",
                "Encrypted": True,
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
                "InstanceId": f"i-{prefix}bc1234567890001",
                "InstanceType": "m5.large",
                "AvailabilityZone": f"{region}b",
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
                "InstanceId": f"i-{prefix}bc1234567890002",
                "InstanceType": "t3.medium",
                "AvailabilityZone": f"{region}c",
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
