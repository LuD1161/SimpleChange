# Read-only ingest role for Simplified Security.
# Mirrors deploy/onboarding/cloudformation/ingest-role.yaml exactly: same trust,
# same permissions, no write/modify/delete actions anywhere.

locals {
  # The S3 buckets we were given read access to, if any.
  s3_bucket_arns = compact([var.trail_bucket_arn, var.tfstate_bucket_arn])
  s3_object_arns = [for arn in local.s3_bucket_arns : "${arn}/*"]
  grant_s3_read  = length(local.s3_bucket_arns) > 0
}

data "aws_iam_policy_document" "assume" {
  statement {
    sid     = "AssumeWithExternalId"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "AWS"
      identifiers = [var.platform_principal_arn]
    }

    condition {
      test     = "StringEquals"
      variable = "sts:ExternalId"
      values   = [var.external_id]
    }
  }
}

data "aws_iam_policy_document" "ingest" {
  statement {
    sid    = "CloudTrailManagementRead"
    effect = "Allow"
    actions = [
      "cloudtrail:LookupEvents",
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetTrailStatus",
    ]
    resources = ["*"]
  }

  dynamic "statement" {
    for_each = local.grant_s3_read ? [1] : []
    content {
      sid       = "S3BucketList"
      effect    = "Allow"
      actions   = ["s3:ListBucket"]
      resources = local.s3_bucket_arns
    }
  }

  dynamic "statement" {
    for_each = local.grant_s3_read ? [1] : []
    content {
      sid       = "S3ObjectGet"
      effect    = "Allow"
      actions   = ["s3:GetObject"]
      resources = local.s3_object_arns
    }
  }
}

resource "aws_iam_role" "ingest" {
  name                 = var.role_name
  description          = "Read-only role for Simplified Security change-ingest (CloudTrail only)."
  max_session_duration = 3600
  assume_role_policy   = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role_policy" "ingest" {
  name   = "cloudtrail-read"
  role   = aws_iam_role.ingest.id
  policy = data.aws_iam_policy_document.ingest.json
}
