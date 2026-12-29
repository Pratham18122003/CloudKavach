output "audit_role_arn" {
  description = "IAM Role ARN to paste into CloudKavach AWS Accounts setup."
  value       = aws_iam_role.cloudkavach_audit.arn
}

output "audit_role_name" {
  description = "Provisioned IAM role name."
  value       = aws_iam_role.cloudkavach_audit.name
}

output "custom_finops_policy_arn" {
  description = "ARN of the custom read-only policy for CloudKavach custom checks and FinOps scans."
  value       = aws_iam_policy.cloudkavach_custom_and_finops_ro.arn
}

output "external_id_enforced" {
  description = "Whether sts:ExternalId condition is enforced on the role trust policy."
  value       = local.use_external_id
}
