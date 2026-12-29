variable "aws_region" {
  description = "Default AWS region used for provider initialization."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = can(regex("^[a-z]{2}(-[a-z0-9]+)+-\\d+$", var.aws_region))
    error_message = "aws_region must be a valid AWS region identifier (e.g., us-east-1)."
  }
}

variable "role_name" {
  description = "Name of the read-only IAM role assumed by CloudKavach."
  type        = string
  default     = "CloudKavachReadOnlyAuditRole"

  validation {
    condition     = can(regex("^[A-Za-z0-9+=,.@_-]{2,64}$", var.role_name))
    error_message = "role_name must be 2-64 valid IAM role characters."
  }
}

variable "trusted_principal_arn" {
  description = "ARN of the trusted IAM user/role/account principal allowed to assume the audit role."
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::\\d{12}:(root|user/.+|role/.+)$", var.trusted_principal_arn))
    error_message = "trusted_principal_arn must be a valid 12-digit AWS IAM principal ARN."
  }
}

variable "external_id" {
  description = "Optional ExternalId required when CloudKavach calls sts:AssumeRole (recommended)."
  type        = string
  default     = ""
  sensitive   = true
}

variable "max_session_duration" {
  description = "Maximum STS assume-role session duration in seconds (3600 = 1 hour)."
  type        = number
  default     = 3600

  validation {
    condition     = var.max_session_duration >= 900 && var.max_session_duration <= 43200
    error_message = "max_session_duration must be between 900 and 43200 seconds."
  }
}

variable "enable_finops_cloudwatch" {
  description = "Grant read-only EC2/EBS/CloudWatch metrics permissions for FinOps idle/waste detection."
  type        = bool
  default     = true
}

variable "attach_aws_security_audit_policy" {
  description = "Attach the AWS-managed ReadOnly SecurityAudit policy for broad Prowler coverage."
  type        = bool
  default     = true
}

variable "tags" {
  description = "Required cost-allocation and governance tags applied to the IAM resources."
  type        = map(string)
  default = {
    Owner   = "cloud-security-trainee"
    Env     = "sandbox"
    Service = "cloudkavach"
  }
}
