# Read-only role for `simple-change backfill`

`simple-change backfill` reads your change history from CloudTrail. To do that
it assumes a role **in your own account** that you create and control. This
directory has two equivalent ways to create that role — pick one:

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

The role trusts **one** principal you choose — the IAM user or role you run
`simple-change backfill` as — and only when it presents the **external ID**
you pick:

```json
"Condition": { "StringEquals": { "sts:ExternalId": "<your external id>" } }
```

Pick the external ID yourself, for example with `openssl rand -hex 16`, and
pass the same value to `backfill --external-id`. It is **required** (no
default). It still guards against a
[confused-deputy](https://docs.aws.amazon.com/IAM/latest/UserGuide/confused-deputy.html)
attack when the trusted principal is shared, such as a role in a central
security account that assumes roles in many accounts: someone else who can
steer that principal cannot use it to reach your role without your external ID.

## CloudFormation

### CLI

```bash
aws cloudformation deploy \
  --template-file cloudformation/ingest-role.yaml \
  --stack-name SimpleChangeReadOnly \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides \
    TrustedPrincipalArn=arn:aws:iam::111111111111:role/SecurityTeam \
    ExternalId="$EXTERNAL_ID"
```

### Optional: "Launch Stack" URL

If your team hosts the template itself (for example in an S3 bucket or on a Git
host the browser can reach), a console URL in this shape opens the stack with
its parameters filled in:

```
https://console.aws.amazon.com/cloudformation/home?region=<REGION>#/stacks/create/review
  ?templateURL=<HTTPS URL to ingest-role.yaml>
  &stackName=SimpleChangeReadOnly
  &param_TrustedPrincipalArn=<TRUSTED PRINCIPAL ARN>
  &param_ExternalId=<EXTERNAL ID>
```

The console shows the stack, including the exact permissions, before anything
is created.

## Terraform

```hcl
module "simple_change_read_only" {
  source = "github.com/LuD1161/SimpleChange//deploy/onboarding/terraform"

  trusted_principal_arn = "arn:aws:iam::111111111111:role/SecurityTeam"
  external_id           = var.simple_change_external_id # keep in a tfvar/secret

  # Optional S3 read access — omit for CloudTrail-only:
  # trail_bucket_arn   = "arn:aws:s3:::example-cloudtrail-bucket"
  # tfstate_bucket_arn = "arn:aws:s3:::example-tfstate-bucket"
}

output "simple_change_role_arn" {
  value = module.simple_change_read_only.role_arn
}
```

## Use the role

Pass the role's ARN (the CloudFormation `RoleArn` output or the Terraform
`role_arn` output) and your external ID to `backfill`, running as the trusted
principal:

```bash
simple-change backfill --role-arn arn:aws:iam::111111111111:role/SimpleChangeReadOnly \
  --external-id "$EXTERNAL_ID" --account 111111111111 --region us-east-1 --out - \
  | simple-change timeline ingest --in -
```

## Notes

- All example account IDs (`111111111111`), ARNs, and external IDs here are
  **placeholders**. Use your own values.
- The role's `MaxSessionDuration` is one hour.
- This role is **read-only** and only for reading history. Anything that
  changes resources would need a separate, narrower role that you create on
  purpose — never this one.
