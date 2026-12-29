"""Read-only FinOps & AWS cost-waste scanner with mock/offline and boto3 modes."""

from __future__ import annotations

import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Literal

import boto3
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound

from app.finops.fixtures import get_mock_aws_snapshot
from app.finops.models import (
    ESTIMATE_DISCLAIMER,
    FinOpsConfig,
    FinOpsFinding,
    FinOpsScanResult,
    FinOpsSummary,
)

# Heuristic on-demand reference prices (USD/month) for rough waste estimation only.
_GP2_PRICE_PER_GB_MO = 0.10
_GP3_PRICE_PER_GB_MO = 0.08
_SNAPSHOT_PRICE_PER_GB_MO = 0.05
_EC2_APPROX_MONTHLY_USD: dict[str, float] = {
    "t3.micro": 7.60,
    "t3.small": 15.20,
    "t3.medium": 30.37,
    "t3.large": 60.74,
    "t3a.medium": 27.30,
    "m5.large": 70.08,
    "m5.xlarge": 140.16,
    "m6i.large": 70.08,
    "c5.large": 62.05,
    "r5.large": 91.98,
}
_DEFAULT_EC2_MONTHLY_USD = 45.00

_BOTO_CONFIG = BotoConfig(
    connect_timeout=5,
    read_timeout=15,
    retries={"max_attempts": 3, "mode": "standard"},
)


def _tags_to_dict(raw_tags: list[dict[str, Any]] | None) -> dict[str, str]:
    result: dict[str, str] = {}
    for entry in raw_tags or []:
        key = str(entry.get("Key") or "").strip()
        if key:
            result[key] = str(entry.get("Value") or "").strip()
    return result


def _estimate_ec2_monthly_usd(instance_type: str) -> float:
    return _EC2_APPROX_MONTHLY_USD.get(instance_type.lower(), _DEFAULT_EC2_MONTHLY_USD)


class FinOpsScanner:
    """Evaluates read-only AWS inventory for cost waste and tagging compliance."""

    def __init__(self, config: FinOpsConfig | None = None) -> None:
        self.config = config or FinOpsConfig()

    def evaluate_inventory(
        self,
        *,
        volumes: list[dict[str, Any]],
        snapshots: list[dict[str, Any]],
        instances: list[dict[str, Any]],
        region: str,
        now: datetime | None = None,
    ) -> list[FinOpsFinding]:
        """Evaluate normalized EC2/EBS/Snapshot dicts and emit FinOps findings."""
        ref_now = now or datetime.now(timezone.utc)
        findings: list[FinOpsFinding] = []
        required_tags = [t.strip() for t in self.config.required_tags if t.strip()]

        for vol in volumes:
            vol_id = str(vol.get("VolumeId") or "unknown")
            state = str(vol.get("State") or "").lower()
            vol_type = str(vol.get("VolumeType") or "gp2").lower()
            size_gb = int(vol.get("Size") or 0)
            tags = _tags_to_dict(vol.get("Tags"))
            az = vol.get("AvailabilityZone")
            encrypted = bool(vol.get("Encrypted", False))
            create_dt = vol.get("CreateTime")
            vol_age_days = (
                max(
                    0,
                    (
                        ref_now
                        - (
                            create_dt.replace(tzinfo=timezone.utc)
                            if create_dt.tzinfo is None
                            else create_dt
                        )
                    ).days,
                )
                if isinstance(create_dt, datetime)
                else None
            )

            is_unattached = state == "available" and not vol.get("Attachments")
            if is_unattached:
                est_savings = round(size_gb * _GP2_PRICE_PER_GB_MO, 2)
                findings.append(
                    FinOpsFinding(
                        check_id="finops_ebs_unattached_volume",
                        category="unattached_ebs",
                        severity="High" if est_savings >= 15.0 else "Medium",
                        service="ec2",
                        region=region,
                        resource_id=vol_id,
                        title=f"Unattached EBS volume ({size_gb} GiB {vol_type})",
                        detail=(
                            f"EBS volume {vol_id} is in 'available' state with zero active attachments "
                            f"({size_gb} GiB {vol_type}). Heuristic estimate: ~${est_savings:.2f}/mo."
                        ),
                        remediation="Snapshot if needed for retention, then delete unattached EBS volume.",
                        estimated_monthly_savings_usd=est_savings,
                        tags=tags,
                        metadata={
                            "resource_type": "ebs_volume",
                            "resource_name": tags.get("Name"),
                            "availability_zone": az,
                            "encrypted": encrypted,
                            "volume_type": vol_type,
                            "size_gib": size_gb,
                            "state": state,
                            "age_days": vol_age_days,
                            "current_monthly_usd": est_savings,
                            "target_monthly_usd": 0.0,
                            "estimated_annual_savings_usd": round(est_savings * 12.0, 2),
                        },
                    )
                )

            # Avoid double-counting: only attached/in-use gp2 volumes are gp3 migration candidates.
            if vol_type == "gp2" and size_gb > 0 and not is_unattached:
                current_cost = round(size_gb * _GP2_PRICE_PER_GB_MO, 2)
                target_cost = round(size_gb * _GP3_PRICE_PER_GB_MO, 2)
                delta_savings = round(current_cost - target_cost, 2)
                findings.append(
                    FinOpsFinding(
                        check_id="finops_ebs_gp2_migration",
                        category="gp2_to_gp3",
                        severity="Medium" if delta_savings >= 10.0 else "Low",
                        service="ec2",
                        region=region,
                        resource_id=vol_id,
                        title=f"EBS gp2 to gp3 migration candidate ({size_gb} GiB)",
                        detail=(
                            f"Volume {vol_id} uses legacy gp2 storage ({size_gb} GiB). Migrating to gp3 "
                            f"provides 3,000 baseline IOPS at lower cost (~${delta_savings:.2f}/mo heuristic)."
                        ),
                        remediation="Modify volume type from gp2 to gp3 during an approved maintenance window.",
                        estimated_monthly_savings_usd=delta_savings,
                        tags=tags,
                        metadata={
                            "resource_type": "ebs_volume",
                            "resource_name": tags.get("Name"),
                            "availability_zone": az,
                            "encrypted": encrypted,
                            "volume_type": vol_type,
                            "target_volume_type": "gp3",
                            "size_gib": size_gb,
                            "iops": vol.get("Iops"),
                            "current_monthly_usd": current_cost,
                            "target_monthly_usd": target_cost,
                            "estimated_annual_savings_usd": round(delta_savings * 12.0, 2),
                        },
                    )
                )

            missing = [key for key in required_tags if not tags.get(key)]
            if missing:
                findings.append(
                    FinOpsFinding(
                        check_id="finops_missing_required_tags",
                        category="missing_tags",
                        severity="Low",
                        service="ec2",
                        region=region,
                        resource_id=vol_id,
                        title=f"EBS volume missing required tags ({', '.join(missing)})",
                        detail=(
                            f"Volume {vol_id} lacks required cost-allocation tag(s): {', '.join(missing)}."
                        ),
                        remediation=f"Apply standardized cost-allocation tags ({', '.join(required_tags)}).",
                        estimated_monthly_savings_usd=0.0,
                        tags=tags,
                        metadata={
                            "resource_type": "ebs_volume",
                            "resource_name": tags.get("Name"),
                            "availability_zone": az,
                            "size_gib": size_gb,
                            "missing_tags": missing,
                        },
                    )
                )

        stale_cutoff = ref_now - timedelta(days=self.config.snapshot_stale_days)
        for snap in snapshots:
            snap_id = str(snap.get("SnapshotId") or "unknown")
            size_gb = int(snap.get("VolumeSize") or 0)
            start_time = snap.get("StartTime")
            tags = _tags_to_dict(snap.get("Tags"))
            encrypted = bool(snap.get("Encrypted", False))

            if isinstance(start_time, datetime):
                snap_dt = (
                    start_time.replace(tzinfo=timezone.utc)
                    if start_time.tzinfo is None
                    else start_time
                )
                age_days = max(0, (ref_now - snap_dt).days)
                if snap_dt <= stale_cutoff:
                    est_savings = round(size_gb * _SNAPSHOT_PRICE_PER_GB_MO, 2)
                    findings.append(
                        FinOpsFinding(
                            check_id="finops_ebs_stale_snapshot",
                            category="stale_snapshot",
                            severity="Medium" if est_savings >= 10.0 else "Low",
                            service="ec2",
                            region=region,
                            resource_id=snap_id,
                            title=f"Stale EBS snapshot ({age_days} days old, {size_gb} GiB)",
                            detail=(
                                f"Snapshot {snap_id} is {age_days} days old (threshold "
                                f"{self.config.snapshot_stale_days}d). Heuristic estimate: ~${est_savings:.2f}/mo."
                            ),
                            remediation="Verify AMI/compliance retention policy and prune obsolete snapshots via DLM.",
                            estimated_monthly_savings_usd=est_savings,
                            tags=tags,
                            metadata={
                                "resource_type": "ebs_snapshot",
                                "description": snap.get("Description"),
                                "encrypted": encrypted,
                                "age_days": age_days,
                                "size_gib": size_gb,
                                "current_monthly_usd": est_savings,
                                "target_monthly_usd": 0.0,
                                "estimated_annual_savings_usd": round(est_savings * 12.0, 2),
                            },
                        )
                    )

            missing = [key for key in required_tags if not tags.get(key)]
            if missing:
                findings.append(
                    FinOpsFinding(
                        check_id="finops_missing_required_tags",
                        category="missing_tags",
                        severity="Low",
                        service="ec2",
                        region=region,
                        resource_id=snap_id,
                        title=f"EBS snapshot missing required tags ({', '.join(missing)})",
                        detail=(
                            f"Snapshot {snap_id} lacks required cost-allocation tag(s): {', '.join(missing)}."
                        ),
                        remediation=f"Apply cost-allocation tags ({', '.join(required_tags)}) to snapshots.",
                        estimated_monthly_savings_usd=0.0,
                        tags=tags,
                        metadata={
                            "resource_type": "ebs_snapshot",
                            "description": snap.get("Description"),
                            "size_gib": size_gb,
                            "missing_tags": missing,
                        },
                    )
                )

        for inst in instances:
            inst_id = str(inst.get("InstanceId") or "unknown")
            inst_type = str(inst.get("InstanceType") or "unknown")
            state_name = str((inst.get("State") or {}).get("Name") or "").lower()
            tags = _tags_to_dict(inst.get("Tags"))
            avg_cpu = inst.get("avg_cpu_percent")
            az = inst.get("AvailabilityZone") or (inst.get("Placement") or {}).get("AvailabilityZone")

            if (
                state_name == "running"
                and isinstance(avg_cpu, (int, float))
                and float(avg_cpu) < self.config.ec2_idle_cpu_threshold
            ):
                monthly_ref = _estimate_ec2_monthly_usd(inst_type)
                est_savings = round(monthly_ref * 0.5, 2)  # Conservative right-size 50% heuristic
                findings.append(
                    FinOpsFinding(
                        check_id="finops_ec2_idle_instance",
                        category="idle_ec2",
                        severity="High" if est_savings >= 30.0 else "Medium",
                        service="ec2",
                        region=region,
                        resource_id=inst_id,
                        title=f"Idle/underutilized EC2 instance ({inst_type}, {avg_cpu:.1f}% avg CPU)",
                        detail=(
                            f"Instance {inst_id} ({inst_type}) averaged {avg_cpu:.2f}% CPU over "
                            f"{self.config.ec2_lookback_days}d (< {self.config.ec2_idle_cpu_threshold:.1f}%). "
                            f"Heuristic right-size/stop estimate: ~${est_savings:.2f}/mo."
                        ),
                        remediation="Review network/memory usage, downsize instance family, or schedule stop/start.",
                        estimated_monthly_savings_usd=est_savings,
                        tags=tags,
                        metadata={
                            "resource_type": "ec2_instance",
                            "resource_name": tags.get("Name"),
                            "availability_zone": az,
                            "instance_type": inst_type,
                            "avg_cpu_percent": round(float(avg_cpu), 2),
                            "lookback_days": self.config.ec2_lookback_days,
                            "current_monthly_usd": round(monthly_ref, 2),
                            "target_monthly_usd": round(monthly_ref - est_savings, 2),
                            "estimated_annual_savings_usd": round(est_savings * 12.0, 2),
                        },
                    )
                )

            missing = [key for key in required_tags if not tags.get(key)]
            if missing:
                findings.append(
                    FinOpsFinding(
                        check_id="finops_missing_required_tags",
                        category="missing_tags",
                        severity="Low",
                        service="ec2",
                        region=region,
                        resource_id=inst_id,
                        title=f"EC2 instance missing required tags ({', '.join(missing)})",
                        detail=(
                            f"Instance {inst_id} lacks required cost-allocation tag(s): {', '.join(missing)}."
                        ),
                        remediation=f"Tag instance with required keys ({', '.join(required_tags)}).",
                        estimated_monthly_savings_usd=0.0,
                        tags=tags,
                        metadata={
                            "resource_type": "ec2_instance",
                            "resource_name": tags.get("Name"),
                            "availability_zone": az,
                            "instance_type": inst_type,
                            "missing_tags": missing,
                        },
                    )
                )

        return findings

    def _build_boto_session(
        self,
        *,
        auth_type: str,
        profile_name: str | None,
        role_arn: str | None,
        external_id: str | None,
        region: str,
    ) -> tuple[boto3.Session, str | None, list[str]]:
        warnings: list[str] = []
        if auth_type == "profile":
            session = boto3.Session(profile_name=profile_name, region_name=region)
            account_id = str(session.client("sts", config=_BOTO_CONFIG).get_caller_identity().get("Account") or "")
            return session, account_id or None, warnings

        if auth_type == "role_arn" and role_arn:
            base_sts = boto3.Session(region_name=region).client("sts", config=_BOTO_CONFIG)
            assume_kwargs: dict[str, Any] = {
                "RoleArn": role_arn,
                "RoleSessionName": "CloudKavachFinOpsAudit",
                "DurationSeconds": 900,
            }
            if external_id:
                assume_kwargs["ExternalId"] = external_id
            assumed = base_sts.assume_role(**assume_kwargs)
            creds = assumed["Credentials"]
            session = boto3.Session(
                aws_access_key_id=creds["AccessKeyId"],
                aws_secret_access_key=creds["SecretAccessKey"],
                aws_session_token=creds["SessionToken"],
                region_name=region,
            )
            account_id = str(session.client("sts", config=_BOTO_CONFIG).get_caller_identity().get("Account") or "")
            del creds, assumed
            return session, account_id or None, warnings

        session = boto3.Session(region_name=region)
        return session, None, warnings

    def _collect_aws_region_inventory(
        self,
        session: boto3.Session,
        *,
        region: str,
        now: datetime,
    ) -> tuple[dict[str, list[dict[str, Any]]], list[str]]:
        warnings: list[str] = []
        ec2 = session.client("ec2", region_name=region, config=_BOTO_CONFIG)
        cw = session.client("cloudwatch", region_name=region, config=_BOTO_CONFIG)

        volumes: list[dict[str, Any]] = []
        snapshots: list[dict[str, Any]] = []
        instances: list[dict[str, Any]] = []

        try:
            for page in ec2.get_paginator("describe_volumes").paginate():
                volumes.extend(page.get("Volumes", []))
        except ClientError as exc:
            warnings.append(
                f"[{region}] ec2:DescribeVolumes failed ({exc.response.get('Error', {}).get('Code', 'ClientError')})."
            )

        try:
            for page in ec2.get_paginator("describe_snapshots").paginate(OwnerIds=["self"]):
                snapshots.extend(page.get("Snapshots", []))
        except ClientError as exc:
            warnings.append(
                f"[{region}] ec2:DescribeSnapshots failed ({exc.response.get('Error', {}).get('Code', 'ClientError')})."
            )

        try:
            for page in ec2.get_paginator("describe_instances").paginate():
                for res in page.get("Reservations", []):
                    for inst in res.get("Instances", []):
                        inst_copy = dict(inst)
                        if str((inst.get("State") or {}).get("Name") or "").lower() == "running":
                            try:
                                metrics = cw.get_metric_statistics(
                                    Namespace="AWS/EC2",
                                    MetricName="CPUUtilization",
                                    Dimensions=[{"Name": "InstanceId", "Value": inst["InstanceId"]}],
                                    StartTime=now - timedelta(days=self.config.ec2_lookback_days),
                                    EndTime=now,
                                    Period=86400,
                                    Statistics=["Average"],
                                )
                                points = metrics.get("Datapoints", [])
                                if points:
                                    inst_copy["avg_cpu_percent"] = sum(
                                        float(p.get("Average", 0.0)) for p in points
                                    ) / len(points)
                            except ClientError as exc:
                                warnings.append(
                                    f"[{region}] cloudwatch:GetMetricStatistics failed for {inst.get('InstanceId')} "
                                    f"({exc.response.get('Error', {}).get('Code', 'ClientError')})."
                                )
                        instances.append(inst_copy)
        except ClientError as exc:
            warnings.append(
                f"[{region}] ec2:DescribeInstances failed ({exc.response.get('Error', {}).get('Code', 'ClientError')})."
            )

        return {"volumes": volumes, "snapshots": snapshots, "instances": instances}, warnings

    def _scan_aws_region(
        self,
        session: boto3.Session,
        *,
        region: str,
        now: datetime,
    ) -> tuple[list[FinOpsFinding], list[str]]:
        inv, warnings = self._collect_aws_region_inventory(session, region=region, now=now)
        return (
            self.evaluate_inventory(
                volumes=inv["volumes"],
                snapshots=inv["snapshots"],
                instances=inv["instances"],
                region=region,
                now=now,
            ),
            warnings,
        )

    def scan(
        self,
        *,
        mode: Literal["mock", "aws"] = "mock",
        auth_type: str = "profile",
        profile_name: str | None = None,
        role_arn: str | None = None,
        external_id: str | None = None,
        now: datetime | None = None,
    ) -> FinOpsScanResult:
        """Execute FinOps waste detection in offline mock mode or read-only AWS mode."""
        started = time.perf_counter()
        ref_now = now or datetime.now(timezone.utc)
        regions = list(dict.fromkeys(self.config.regions or ["us-east-1"]))
        all_findings: list[FinOpsFinding] = []
        warnings: list[str] = []
        account_id: str | None = None
        vol_count = 0
        snap_count = 0
        inst_count = 0

        if mode == "mock":
            for reg in regions:
                snap = get_mock_aws_snapshot(region=reg, now=ref_now)
                account_id = str(snap.get("account_id") or "111122223333")
                vol_count += len(snap["volumes"])
                snap_count += len(snap["snapshots"])
                inst_count += len(snap["instances"])
                all_findings.extend(
                    self.evaluate_inventory(
                        volumes=snap["volumes"],
                        snapshots=snap["snapshots"],
                        instances=snap["instances"],
                        region=reg,
                        now=ref_now,
                    )
                )
        else:
            try:
                session, account_id, session_warnings = self._build_boto_session(
                    auth_type=auth_type,
                    profile_name=profile_name,
                    role_arn=role_arn,
                    external_id=external_id,
                    region=regions[0],
                )
                warnings.extend(session_warnings)
                for reg in regions:
                    inv, reg_warnings = self._collect_aws_region_inventory(
                        session, region=reg, now=ref_now
                    )
                    vol_count += len(inv["volumes"])
                    snap_count += len(inv["snapshots"])
                    inst_count += len(inv["instances"])
                    all_findings.extend(
                        self.evaluate_inventory(
                            volumes=inv["volumes"],
                            snapshots=inv["snapshots"],
                            instances=inv["instances"],
                            region=reg,
                            now=ref_now,
                        )
                    )
                    warnings.extend(reg_warnings)
            except (ProfileNotFound, NoCredentialsError, ClientError, BotoCoreError) as exc:
                warnings.append(f"AWS FinOps scan skipped/partial due to {exc.__class__.__name__}.")

        savings_by_category: dict[str, float] = defaultdict(float)
        savings_by_region: dict[str, float] = defaultdict(float)
        untagged_resources: set[str] = set()

        for item in all_findings:
            savings_by_category[item.category] += item.estimated_monthly_savings_usd
            savings_by_region[item.region] += item.estimated_monthly_savings_usd
            if item.category == "missing_tags":
                untagged_resources.add(f"{item.region}:{item.resource_id}")

        total_resources = vol_count + snap_count + inst_count
        untagged_count = len(untagged_resources)
        tagged_count = max(0, total_resources - untagged_count)
        tag_compliance = (
            round((tagged_count / total_resources) * 100.0, 1)
            if total_resources > 0
            else 100.0
        )

        monthly_total = round(sum(f.estimated_monthly_savings_usd for f in all_findings), 2)
        summary = FinOpsSummary(
            total_findings=len(all_findings),
            by_category=dict(Counter(f.category for f in all_findings)),
            by_severity=dict(Counter(f.severity for f in all_findings)),
            by_region=dict(Counter(f.region for f in all_findings)),
            savings_by_category={k: round(v, 2) for k, v in sorted(savings_by_category.items())},
            savings_by_region={k: round(v, 2) for k, v in sorted(savings_by_region.items())},
            resources_scanned={
                "volumes": vol_count,
                "snapshots": snap_count,
                "instances": inst_count,
                "total": total_resources,
            },
            tagged_resources_count=tagged_count,
            untagged_resources_count=untagged_count,
            tag_compliance_percent=tag_compliance,
            estimated_monthly_savings_usd=monthly_total,
            estimated_annual_savings_usd=round(monthly_total * 12.0, 2),
            is_heuristic_estimate=True,
            estimate_disclaimer=ESTIMATE_DISCLAIMER,
        )

        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        return FinOpsScanResult(
            mode=mode,
            account_id=account_id,
            regions_scanned=regions,
            generated_at=ref_now,
            summary=summary,
            findings=all_findings,
            warnings=warnings,
            scan_metadata={
                "duration_ms": duration_ms,
                "pricing_reference": "aws-on-demand-heuristic-v1",
                "thresholds": {
                    "snapshot_stale_days": self.config.snapshot_stale_days,
                    "ec2_idle_cpu_threshold": self.config.ec2_idle_cpu_threshold,
                    "ec2_lookback_days": self.config.ec2_lookback_days,
                    "required_tags": self.config.required_tags,
                },
            },
        )


def run_finops_scan(
    *,
    mode: Literal["mock", "aws"] = "mock",
    config: FinOpsConfig | None = None,
    auth_type: str = "profile",
    profile_name: str | None = None,
    role_arn: str | None = None,
    external_id: str | None = None,
) -> FinOpsScanResult:
    """Convenience entrypoint to execute a FinOps scan."""
    return FinOpsScanner(config=config).scan(
        mode=mode,
        auth_type=auth_type,
        profile_name=profile_name,
        role_arn=role_arn,
        external_id=external_id,
    )
