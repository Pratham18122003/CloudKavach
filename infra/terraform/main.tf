locals {
  use_external_id = length(trimspace(var.external_id)) > 0
}

data "aws_iam_policy_document" "assume_role_trust" {
  statement {
    sid     = "AllowCloudKavachReadOnlyAssumeRole"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [var.trusted_principal_arn]
    }

    dynamic "condition" {
      for_each = local.use_external_id ? [1] : []
      content {
        test     = "StringEquals"
        variable = "sts:ExternalId"
        values   = [var.external_id]
      }
    }
  }
}

resource "aws_iam_role" "cloudkavach_audit" {
  name                 = var.role_name
  description          = "Least-privilege read-only IAM role for CloudKavach Prowler security and FinOps auditing."
  assume_role_policy   = data.aws_iam_policy_document.assume_role_trust.json
  max_session_duration = var.max_session_duration
  tags                 = var.tags
}

data "aws_iam_policy_document" "cloudkavach_custom_and_finops_ro" {
  statement {
    sid    = "CloudKavachCustomChecksReadOnly"
    effect = "Allow"
    actions = [
      "sts:GetCallerIdentity",
      "sqs:ListQueues",
      "sqs:GetQueueAttributes",
      "sns:ListTopics",
      "sns:GetTopicAttributes",
      "lambda:ListFunctions",
      "lambda:GetFunctionConcurrency",
    ]
    resources = ["*"]
  }

  dynamic "statement" {
    for_each = var.enable_finops_cloudwatch ? [1] : []
    content {
      sid    = "CloudKavachFinOpsReadOnly"
      effect = "Allow"
      actions = [
        "ec2:DescribeRegions",
        "ec2:DescribeVolumes",
        "ec2:DescribeSnapshots",
        "ec2:DescribeInstances",
        "ec2:DescribeTags",
        "cloudwatch:GetMetricStatistics",
        "cloudwatch:ListMetrics",
      ]
      resources = ["*"]
    }
  }
}

resource "aws_iam_policy" "cloudkavach_custom_and_finops_ro" {
  name        = "${var.role_name}Policy"
  description = "Least-privilege read-only permissions for CloudKavach custom checks and FinOps waste scans."
  policy      = data.aws_iam_policy_document.cloudkavach_custom_and_finops_ro.json
  tags        = var.tags
}

resource "aws_iam_role_policy_attachment" "custom_and_finops_attach" {
  role       = aws_iam_role.cloudkavach_audit.name
  policy_arn = aws_iam_policy.cloudkavach_custom_and_finops_ro.arn
}

resource "aws_iam_role_policy_attachment" "aws_security_audit" {
  count      = var.attach_aws_security_audit_policy ? 1 : 0
  role       = aws_iam_role.cloudkavach_audit.name
  policy_arn = "arn:aws:iam::aws:policy/SecurityAudit"
}
