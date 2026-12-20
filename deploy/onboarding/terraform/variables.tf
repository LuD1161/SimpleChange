variable "trusted_principal_arn" {
  description = "ARN of the one principal allowed to assume this role: the IAM user or role you run simple-change backfill as (e.g. arn:aws:iam::111111111111:role/SecurityTeam)."
  type        = string

  validation {
    condition     = can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:(root|role/.+|user/.+)$", var.trusted_principal_arn))
    error_message = "Must be an IAM principal ARN: account root, a role, or a user."
  }
}

variable "external_id" {
  description = "External ID you pick (e.g. openssl rand -hex 16). Required: the role can only be assumed when this exact value is presented (confused-deputy protection when the trusted principal is shared)."
  type        = string
  sensitive   = true

  validation {
    condition     = can(regex("^[A-Za-z0-9+=,.@:/_-]{8,256}$", var.external_id))
    error_message = "External ID must be 8-256 chars: letters, digits, and + = , . @ : / _ - only."
  }
}

variable "role_name" {
  description = "Name of the IAM role to create."
  type        = string
  default     = "SimpleChangeReadOnly"

  validation {
    condition     = can(regex("^[A-Za-z0-9+=,.@_-]{1,64}$", var.role_name))
    error_message = "Role name must be 1-64 chars matching IAM's allowed set."
  }
}

variable "trail_bucket_arn" {
  description = "Optional. ARN of the S3 bucket holding delivered CloudTrail logs. Empty grants no S3 access."
  type        = string
  default     = ""

  validation {
    condition     = var.trail_bucket_arn == "" || can(regex("^arn:aws[a-z-]*:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.trail_bucket_arn))
    error_message = "trail_bucket_arn must be empty or a single S3 bucket ARN (no wildcards or paths)."
  }
}

variable "tfstate_bucket_arn" {
  description = "Optional. ARN of the S3 bucket holding Terraform state. Empty grants no S3 access."
  type        = string
  default     = ""

  validation {
    condition     = var.tfstate_bucket_arn == "" || can(regex("^arn:aws[a-z-]*:s3:::[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", var.tfstate_bucket_arn))
    error_message = "tfstate_bucket_arn must be empty or a single S3 bucket ARN (no wildcards or paths)."
  }
}

variable "tfstate_key_prefix" {
  description = "Optional. Key prefix inside the Terraform state bucket to scope reads to (e.g. \"prod/\"). Empty means the whole bucket. SimpleChange reads only resource addresses from state."
  type        = string
  default     = ""
}

variable "trail_kms_key_arn" {
  description = "Optional. If the CloudTrail bucket is SSE-KMS encrypted, the ARN of that KMS key. Grants kms:Decrypt on that one key only, used through S3. Empty grants no KMS access."
  type        = string
  default     = ""

  validation {
    condition     = var.trail_kms_key_arn == "" || can(regex("^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f-]+$", var.trail_kms_key_arn))
    error_message = "trail_kms_key_arn must be empty or a single KMS key ARN."
  }
}
