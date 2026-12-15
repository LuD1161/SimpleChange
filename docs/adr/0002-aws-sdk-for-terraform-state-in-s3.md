# ADR-0002 (SimpleChange): read Terraform state from S3 with the AWS SDK for Go v2

## Status

accepted (2026-12-14)

## Context

The Terraform state index (board task T028, `internal/tfstate`) says whether a changed AWS resource is declared in Terraform. Most teams keep state in an S3 backend, so SimpleChange must read `s3://bucket/key` objects, read-only, with the credentials the operator already has. Until now SimpleChange had one module dependency (a JSON Schema validator) and made no AWS calls.

The credentials must come from the standard AWS chain: environment variables, the shared config and credentials files with profiles, IAM Identity Center (SSO) sessions, web identity tokens (CI), and container and instance roles. Operators expect any AWS tool to honour that chain the same way the AWS CLI does.

## Options

- **The AWS SDK for Go v2** (`github.com/aws/aws-sdk-go-v2/config` and `service/s3`). It is the vendor-maintained client, and it implements the whole credential chain, SigV4 signing, retries, regional endpoints and S3's addressing rules. Its cost is a dependency tree of about 18 modules (the SDK's own modules and `smithy-go`, all from AWS) and a larger binary: 15.4 MB becomes 28.3 MB (linux/amd64).
- **Shell out to the `aws` CLI** (`aws s3 cp s3://... -`). This adds no Go dependency, but it needs the CLI installed and on `PATH` in every place SimpleChange runs. Errors would come back as text to parse, and a second program would be involved in handling credentials.
- **Plain HTTPS with hand-written SigV4.** This adds no dependency, but the hard part is not signing: it is the credential chain (SSO token caches, `credential_process`, web identity, IMDSv2, container credentials). Re-implementing that is a lot of security-sensitive code to maintain, and it would differ from AWS's behaviour in subtle ways.

## Decision

Use the AWS SDK for Go v2: `config.LoadDefaultConfig` for credentials, and `s3.Client.GetObject` as the only call. The SDK is loaded only when a configured state source is an `s3://` URI. Local state files never build a client or touch credentials.

The SDK is licensed under Apache License 2.0, as are `smithy-go` and the other modules it brings in. Apache 2.0 is compatible with the open-source licences the project is considering.

## Consequences

- AGENTS.md asks for vendor-maintained types where they exist. The S3 request and response are the SDK's own types.
- The binary is larger. The SDK modules are pinned in `go.sum` and updated like any other dependency.
- The read-only promise is visible in the code: the index takes an interface with `GetObject` alone, and a test checks that only GET requests are sent.
- Later AWS reads (such as `cloudtrail:LookupEvents` for the backfill) can use the same SDK without another decision.
