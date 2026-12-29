# CloudKavach Read-Only Audit IAM (Terraform)

Provisions a least-privilege **read-only** IAM role (`CloudKavachReadOnlyAuditRole`) for CloudKavach security and FinOps auditing. No write, modify, delete, or remediation permissions are granted.

## Included Permissions

| Statement | Actions | Purpose |
|---|---|---|
| `CloudKavachCustomChecksReadOnly` | `sts:GetCallerIdentity`, `sqs:ListQueues`, `sqs:GetQueueAttributes`, `sns:ListTopics`, `sns:GetTopicAttributes`, `lambda:ListFunctions`, `lambda:GetFunctionConcurrency` | STS account validation + 3 custom Prowler controls |
| `CloudKavachFinOpsReadOnly` *(opt-in)* | `ec2:DescribeRegions`, `ec2:DescribeVolumes`, `ec2:DescribeSnapshots`, `ec2:DescribeInstances`, `ec2:DescribeTags`, `cloudwatch:GetMetricStatistics`, `cloudwatch:ListMetrics` | Unattached EBS, stale snapshots, `gp2` -> `gp3`, idle EC2 CPU, tag compliance |
| AWS Managed `SecurityAudit` *(opt-in)* | Read-only security metadata | Broad Prowler v5 AWS compliance checks |

## Inputs

| Name | Description | Default |
|---|---|---|
| `aws_region` | Default AWS region | `us-east-1` |
| `role_name` | IAM role name | `CloudKavachReadOnlyAuditRole` |
| `trusted_principal_arn` | Trusted IAM principal ARN allowed to assume the role | *(required)* |
| `external_id` | Optional `sts:ExternalId` guard (`sensitive = true`) | `""` |
| `max_session_duration` | Max STS session seconds (`900..43200`) | `3600` |
| `enable_finops_cloudwatch` | Enable read-only FinOps + CloudWatch permissions | `true` |
| `attach_aws_security_audit_policy` | Attach `arn:aws:iam::aws:policy/SecurityAudit` | `true` |
| `tags` | Required tags (`Owner`, `Env`, `Service`) | sandbox map |

## Outputs

- `audit_role_arn` — Role ARN to configure in CloudKavach `/accounts`
- `audit_role_name` — Role name
- `custom_finops_policy_arn` — Attached read-only policy ARN
- `external_id_enforced` — Boolean indicating whether `sts:ExternalId` is enforced

## Local Validation & Drift Check

```bash
cd infra/terraform
cp terraform.tfvars.example terraform.tfvars
terraform fmt -check -recursive
terraform init -backend=false
terraform validate
```

Run non-interactive drift check from repo root:
```bash
./scripts/check_drift.sh
# or cross-platform Python equivalent:
python scripts/check_drift.py --validate-only
```
