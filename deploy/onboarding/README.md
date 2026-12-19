# Onboarding: read-only ingest role

Simplified Security reads your change history from CloudTrail. To do that it
assumes a role **in your account** that you create and control. This directory
has two equivalent ways to create that role — pick one:

- [`cloudformation/ingest-role.yaml`](cloudformation/ingest-role.yaml) — one stack.
- [`terraform/`](terraform/) — a Terraform module.

Both create the **same** role: same trust, same permissions.

## What the role can do

The role is **read-only**. It has no permission to write, modify, create, or
delete anything. The complete action list is:

| Action | Why | Scope |
| --- | --- | --- |
| `cloudtrail:LookupEvents` | Read the 90-day management-event history. | `*` (the API is not resource-scoped) |
| `cloudtrail:DescribeTrails` | Find which trails exist and where they deliver. | `*` |
| `cloudtrail:GetTrailStatus` | Tell a stopped trail from a running one (coverage gaps). | `*` |
| `s3:GetObject`, `s3:ListBucket` | **Optional.** Read delivered CloudTrail logs and/or Terraform state, only if you pass the bucket ARNs. | exactly the bucket ARN(s) you pass |

There are no other actions. `cloudtrail:LookupEvents`, `DescribeTrails`, and
`GetTrailStatus` are all read-only. `s3:GetObject`/`ListBucket` are granted only
when you pass `TrailBucketArn` / `TfStateBucketArn`, and only for those exact
buckets. Omit them and the role gets no S3 access at all.

**Terraform state scope.** State files can hold plaintext secrets (database
passwords, generated keys). **SimpleChange reads only resource addresses from
state** — never secret values — but the IAM grant should still be as narrow as
possible. Pass `TfStateKeyPrefix` (e.g. `prod/`) to scope reads to one prefix:
`GetObject` is then limited to `${TfStateBucketArn}/${TfStateKeyPrefix}*` and
`ListBucket` is conditioned on `s3:prefix`.

**Encrypted CloudTrail buckets.** If the trail bucket uses SSE-KMS, pass
`TrailKmsKeyArn`. The role then gets `kms:Decrypt` on that one key only, and only
when used through S3 (`kms:ViaService` is `s3.<region>.amazonaws.com`). Without
it, `GetObject` on an SSE-KMS object would simply fail.

## Trust: who can assume it

The role trusts **one** principal — the Simplified Security platform ARN we give
you — and only when it presents your unique **external ID**:

```json
"Condition": { "StringEquals": { "sts:ExternalId": "<your external id>" } }
```

The external ID is **required** (no default). It stops a
[confused-deputy](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html)
attack: another customer of ours cannot have our platform assume your role,
because they do not know your external ID. We give you both the platform ARN and
the external ID when you start onboarding.

## CloudFormation

### One-click "Launch Stack" URL

Build a console URL in this shape (host the template at a URL the customer's
browser can reach — e.g. your public S3 bucket or raw Git host):

```
https://console.aws.amazon.com/cloudformation/home?region=<REGION>#/stacks/create/review
  ?templateURL=<HTTPS URL to ingest-role.yaml>
  &stackName=SimplifiedSecurityIngest
  &param_PlatformPrincipalArn=<PLATFORM ARN>
  &param_ExternalId=<EXTERNAL ID>
```

The customer reviews the stack, including the exact permissions, before they
create it. After the stack finishes, the **`RoleArn`** output is what they paste
back to us.

### CLI

```bash
aws cloudformation deploy \
  --template-file cloudformation/ingest-role.yaml \
  --stack-name SimplifiedSecurityIngest \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    PlatformPrincipalArn=arn:aws:iam::111111111111:role/SimplifiedSecurityPlatform \
    ExternalId=example-external-id-0000
```

## Terraform

```hcl
module "simplified_security_ingest" {
  source = "github.com/LuD1161/SimpleChange//deploy/onboarding/terraform"

  platform_principal_arn = "arn:aws:iam::111111111111:role/SimplifiedSecurityPlatform"
  external_id            = var.simplified_security_external_id # keep in a tfvar/secret

  # Optional S3 read access — omit for CloudTrail-only:
  # trail_bucket_arn   = "arn:aws:s3:::example-cloudtrail-bucket"
  # tfstate_bucket_arn = "arn:aws:s3:::example-tfstate-bucket"
}

output "ingest_role_arn" {
  value = module.simplified_security_ingest.role_arn
}
```

Give us the `role_arn` output to finish onboarding.

## Notes

- All example account IDs (`111111111111`), ARNs, and external IDs here are
  **placeholders**. Use the real values we give you.
- The role's `MaxSessionDuration` is one hour.
- This role is for **ingest only**. Any future remediation is a separate,
  narrower, opt-in role (board T083) — never this one.
