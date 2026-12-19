# Read-only ingest role for Simplified Security.
# Mirrors deploy/onboarding/cloudformation/ingest-role.yaml exactly: same trust,
# same permissions, no write/modify/delete actions anywhere.

locals {
  has_trail     = var.trail_bucket_arn != ""
  has_tfstate   = var.tfstate_bucket_arn != ""
  has_trail_kms = var.trail_kms_key_arn != ""
}

data "aws_region" "current" {}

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
    for_each = local.has_trail ? [1] : []
    content {
      sid       = "TrailBucketGet"
      effect    = "Allow"
      actions   = ["s3:GetObject"]
      resources = ["${var.trail_bucket_arn}/*"]
    }
  }

  dynamic "statement" {
    for_each = local.has_trail ? [1] : []
    content {
      sid       = "TrailBucketList"
      effect    = "Allow"
      actions   = ["s3:ListBucket"]
      resources = [var.trail_bucket_arn]
    }
  }

  dynamic "statement" {
    for_each = local.has_tfstate ? [1] : []
    content {
      sid       = "TfStateBucketGet"
      effect    = "Allow"
      actions   = ["s3:GetObject"]
      resources = ["${var.tfstate_bucket_arn}/${var.tfstate_key_prefix}*"]
    }
  }

  dynamic "statement" {
    for_each = local.has_tfstate ? [1] : []
    content {
      sid       = "TfStateBucketList"
      effect    = "Allow"
      actions   = ["s3:ListBucket"]
      resources = [var.tfstate_bucket_arn]
      condition {
        test     = "StringLike"
        variable = "s3:prefix"
        values   = ["${var.tfstate_key_prefix}*"]
      }
    }
  }

  dynamic "statement" {
    for_each = local.has_trail_kms ? [1] : []
    content {
      sid       = "TrailBucketKmsDecrypt"
      effect    = "Allow"
      actions   = ["kms:Decrypt"]
      resources = [var.trail_kms_key_arn]
      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values   = ["s3.${data.aws_region.current.name}.amazonaws.com"]
      }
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
