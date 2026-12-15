# Attribution rules checked against real CloudTrail (T035)

The `sso_session` and `github_oidc` rules were first scored only against synthetic SimpleEvents records. A wrong assumption about real CloudTrail would not show up there. Board task T035 checks both rules against records captured from a real AWS test account. This note says what was verified, from which fields, and what is still open.

The raw records stay with the maintainer and never go into git. `fixtures/cloudtrail-real/` holds synthesized copies of them. The structure, field names and nesting are kept exactly. Every identifying value is replaced:
- the account becomes `111111111111`;
- the GitHub owner and repo become `example-org` and `oidc-probe`, and their ids become `10000001` and `20000001`;
- the bucket becomes `example-t035-probe`;
- keys become `ASIAEXAMPLE…` and `AROAEXAMPLE…`;
- IPs move to `192.0.2.0/24`;
- event, request and token ids are invented.

`internal/cli/real_shapes_test.go` runs `timeline ingest` and `timeline attribute` over them and compares the result with each sidecar.

## Capture (2026-12-15)

A private GitHub repo ran one `workflow_dispatch` job with `permissions: id-token: write` on GitHub-hosted runners. The job used `aws-actions/configure-aws-credentials` v6.3.2, pinned to its commit, with `aws-region: us-east-1`. It assumed a role that may only tag one test bucket, then called `s3api put-bucket-tagging` and `get-bucket-tagging`. The records were read with `aws cloudtrail lookup-events` (event history, no trail) in us-east-1, us-east-2 and us-west-2. They appeared within about 3 minutes.

## GitHub Actions OIDC (`github_oidc`)

| Assumption | Result | Evidence (field paths) |
|---|---|---|
| The token subject is in the `AssumeRoleWithWebIdentity` record | **Confirmed** | `responseElements.subjectFromWebIdentityToken`; also `userIdentity.userName`, and `userIdentity.principalId` as `<provider-arn>:sts.amazonaws.com:<sub>`. `userIdentity.type` is `WebIdentityUser`. The assume record has no `sessionContext`. |
| The identity provider is named | **Confirmed** | `userIdentity.identityProvider` and `responseElements.provider` are the provider ARN `arn:aws:iam::<account>:oidc-provider/token.actions.githubusercontent.com`. `responseElements.audience` is `sts.amazonaws.com`. The resources list holds the role and, on refused calls, the OIDC provider. |
| Later writes join to the session by access key | **Confirmed** | `responseElements.credentials.accessKeyId` of the assume equals `userIdentity.accessKeyId` of `PutBucketTagging` and `GetBucketTagging`. `responseElements.credentials` also holds `sessionToken` (its length equals `responseElements.sessionTokenSize`) and `expiration`. CloudTrail logs the session token, and it stays usable until `expiration`, so raw records are secret until then. SimpleChange lists `sessionToken` in `secret_fields` and never stores it. The writes also carry `userIdentity.sessionContext.webIdFederationData.federatedProvider` (the provider ARN, with empty `attributes`) and `sessionIssuer.arn` (the role). |
| Region and endpoint | **Recorded** | The assume used the regional endpoint: `tlsDetails.clientProvidedHostHeader` is `sts.us-east-1.amazonaws.com`, `additionalEventData.RequestDetails` is `{awsServingRegion: us-east-1, endpointType: regional}`, and `awsRegion` is `us-east-1`. The writes were logged in `us-east-1`, the bucket's region. No assume record appeared in us-east-2 or us-west-2. The action calls STS in the region the workflow sets, so a workflow with another `aws-region` puts the assume in that region's event history. A per-region ingest must read every region for the join to work. |
| Subject format `repo:<owner>/<repo>:ref:<ref>` | **Refuted for new repos** | GitHub now issues an *immutable* subject, `repo:<owner>@<owner_id>/<repo>@<repo_id>:ref:<ref>`. It is the default for repositories created, renamed or transferred after 2026-07-15 on github.com, and older repositories can opt in ([GitHub docs](https://docs.github.com/en/actions/reference/security/oidc), [changelog](https://github.blog/changelog/2026-04-23-immutable-subject-claims-for-github-actions-oidc-tokens/)). The repo's `GET /repos/{owner}/{repo}/actions/oidc/customization/sub` returned `use_immutable_subject: true`. A trust policy written for the plain subject refuses the token with `AccessDenied`. That refused call is still logged, and its `userIdentity` carries the immutable subject while `responseElements` is null. |

**Engine result on the real records, before the fix (81a3aed):** `PutBucketTagging` got `github_oidc`, confidence high, path `ci`, ref `refs/heads/main`, joined through the access key. The actor id was wrong, though: `example-org@10000001/oidc-probe@20000001` instead of `example-org/oidc-probe`. `githubSubject` took everything between `repo:` and the first `:` as the repo. One repo therefore had two actor ids, one from a plain subject and one from an immutable subject, and neither matched the repo name from other sources.

**Fixed:** `githubSubject` now parses both forms. It splits the repo part on `/` and strips an `@<digits>` suffix from each half; `@` cannot appear in GitHub owner or repo names, so any other `@` makes the subject unparseable. The actor id is `owner/repo` in both forms. The ids are kept in the result as `owner_id` and `repo_id`, which are new add-only fields, and in the evidence. They are the stronger identity, because a deleted and re-created repo with the same name gets a new id. `real_shapes_test.go` now asserts `example-org/oidc-probe` with ids `10000001` and `20000001`. `TestGitHubSubject` covers the plain form, the immutable form and an environment subject (`repo:o@1/r@2:environment:prod`).

Also seen: the `userAgent` of the assume call carries `md/run_id#<run id>` and `md/attempt#<n>` from `configure-aws-credentials`. The default `roleSessionName` is `GitHubActions`. Neither the commit nor the run is in the token subject. Every record carries `tlsDetails.keyExchange` (here `X25519MLKEM768`), a field the synthetic records do not have yet. Secret scanners such as gitleaks flag that value as a generic key, which is a false positive.

## IAM Identity Center (`sso_session`)

| Assumption | Result | Evidence |
|---|---|---|
| Only AWS can create roles under `/aws-reserved/sso.amazonaws.com/` | **Confirmed** | `iam:CreateRole` with path `/aws-reserved/sso.amazonaws.com/`, `/aws-reserved/sso.amazonaws.com/us-east-1/` or `/aws-reserved/` is refused with `InvalidInput`: "The path '…' is reserved for AWS use". The caller had administrator rights in the account. |
| `sessionIssuer.arn` path, session name equals the Identity Center user name, console versus CLI (`sessionCredentialFromConsole`, `onBehalfOf`, `identityStoreArn`) | **Not tested yet** | Identity Center is not enabled in the test organization. It has to be enabled from the management account console, and a sign-in needs a person with a browser and MFA. The owner's steps are on the board under T035. |
