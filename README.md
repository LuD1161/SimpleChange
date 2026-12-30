<div align="center">

<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/brand/logo-light.svg">
    <img src="docs/brand/logo-light.svg" alt="SimpleChange" height="64">
  </picture>
</h1>

### Someone changed prod. Who was it, and was it planned?

A bucket went public. A security group opened SSH to the world. Was that a Terraform apply, a pipeline, or someone clicking in the console?<br>SimpleChange reads your CloudTrail and tells you who made each change, how sure it is, and which changes nobody can explain.

![status](https://img.shields.io/badge/status-pre--alpha-f97316?style=for-the-badge) ![input](https://img.shields.io/badge/input-AWS%20CloudTrail-0891b2?style=for-the-badge) ![lang](https://img.shields.io/badge/lang-Go-00ADD8?style=for-the-badge) ![data](https://img.shields.io/badge/your%20data-stays%20local-16a34a?style=for-the-badge)

[Use cases](#use-cases) · [Install](#install) · [Quick start](#quick-start) · [Your data stays local](#local) · [How it works](#architecture) · [Contributing](CONTRIBUTING.md)

</div>

<p align="center">
  <img src="docs/demo.gif" alt="Terminal demo: simple-change ingests synthetic CloudTrail records, lists who made each change with a confidence level and ClickOps flag, then shows a security group opened to 0.0.0.0/0 on port 22 from the AWS console by a named person" width="800">
</p>

> [!NOTE]
> **Pre-alpha, AWS only.** One Go binary. Give it CloudTrail records as files or on stdin, or let `simple-change backfill` pull the last 90 days from your account through a read-only role. No account to sign up for, no SaaS, no agent to install.

<a id="use-cases"></a>
## 🎯 Use cases

- **"Who opened this bucket to the public?"** `timeline show` prints a resource's full history: each change, its before and after value, and who made it. In the demo data you see the public access block removed and a `Principal: "*"` policy added, both by a named person at high confidence.
- **ClickOps, and ClickOps on Terraform-managed resources.** Every write made from the AWS console, by clicking rather than through code, is flagged as ClickOps. List your Terraform states, and a console write to a resource declared in code is also flagged as *ClickOps on code*, with its Terraform address. CI writes to those resources are marked *planned in code*.
- **Incident response: what did that key or session do?** Attribution walks role chains (up to 5 hops) and links temporary credentials back to the `AssumeRole`, OIDC or SAML call that issued them. `timeline attribute` gives one JSON line per change with the caller, the source identity and the evidence, so you can filter everything one principal touched.
- **Audit evidence: planned or not?** Every change carries an explicit confidence (`high`, `medium`, `low`, or `none` with a reason) and the plain-sentence evidence behind it. Unattributed is a first-class result, never hidden or guessed.
- **"Where else was this secret set?"** Secret values are never stored, only a hint and a keyed fingerprint. `timeline find --fp fp:3f9c` lists every change that set a value with that fingerprint.
- **Measure what nobody can explain.** `simple-change serve` opens a web UI on the changed resources, with the count of unexplained changes beside the total and a page that lists them, newest first, with the reason for each.

SimpleChange explains changes. It does not judge whether a setting is secure and does not raise alerts.

<a id="install"></a>
## 📦 Install

```bash
curl -fsSL https://install.simplifiedsecurity.dev/simple-change.sh | sh
```

The script downloads the archive for your OS and CPU from [GitHub Releases](https://github.com/LuD1161/SimpleChange/releases), so it works from the first published release on. It checks the archive against the release's `checksums.txt` and installs `simple-change` into `/usr/local/bin` when that folder is writable, else `~/.local/bin`. It never runs sudo. `SIMPLE_CHANGE_INSTALL_DIR` picks the folder; `SIMPLE_CHANGE_VERSION` pins a version.

Or build from source with Go 1.27 or later:

```bash
go install github.com/LuD1161/SimpleChange/cmd/simple-change@latest
```

<details>
<summary>Verify the download (cosign)</summary>

`checksums.txt` is signed with cosign (keyless), and each archive comes with an SBOM. To check the signature yourself:

```bash
cosign verify-blob checksums.txt --certificate checksums.txt.pem --signature checksums.txt.sig \
  --certificate-identity-regexp '^https://github.com/LuD1161/SimpleChange/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

</details>

Changes per release: [CHANGELOG.md](CHANGELOG.md).


<a id="quick-start"></a>
## 🚀 Quick start

**1. Ingest CloudTrail you already have.** No AWS access needed: give it files, a folder or stdin. A file ending in `.json` is read as one document (a CloudTrail log file, a `LookupEvents` response or EventBridge events); anything else is read as JSON lines. Gzip (`.gz`) is fine, and `--in` repeats.

```bash
# One CloudTrail log file, as delivered to S3
simple-change timeline ingest --in 111111111111_CloudTrail_us-east-1_20261220T1205Z_abc.json.gz

# A whole folder of them, read recursively (the AWSLogs/ tree as synced from S3;
# CloudTrail-Digest files are skipped)
simple-change timeline ingest --in logs/

# A pipe (--stdin-format json|jsonl says what stdin holds). Piped records have no file
# to read back later, so --raw copy keeps each change's full record.
aws cloudtrail lookup-events --max-results 50 | simple-change timeline ingest --in - --stdin-format json --raw copy
```

**Optional: pull the last 90 days directly.** `backfill` reads the last `--days` (default 90) from your account. It uses your AWS credentials to assume a read-only role that you create in your own account from [deploy/onboarding](deploy/onboarding/README.md) (it trusts the IAM user or role you run as, with an external ID you pick) and writes raw JSONL. When CloudTrail reports a trail that delivers to S3 and the role can read its bucket (pass `TrailBucketArn` when you create the role), `backfill` reads the trail's log files: every account of an organization trail, data events included, without the API's limit of about 2 calls per second per region. Otherwise it walks `LookupEvents` region by region. `--source trail` or `--source lookup` forces one; `--trail-bucket` names the bucket without asking CloudTrail. An organization trail's bucket holds every member account: `--trail-accounts 111111111111` (and `--trail-regions us-east-1,eu-west-1`) reads only those, never listing the others, and `backfill` prints the planned scope before it reads. When `backfill` writes to a database (store mode: `--db` or `SIMPLE_CHANGE_DATABASE_URL` names a Postgres server or a SQLite file) it remembers how far each account and region was read, so a rerun reads only new files. It also re-reads the last hour of files before that point, because CloudTrail sometimes delivers a file a few minutes after the time in its name. A file delivered more than an hour late is missed; `--trail-rescan 24h` (or longer) catches those, at the cost of re-reading that many more files on every run.

```bash
simple-change backfill --role-arn arn:aws:iam::111111111111:role/SimpleChangeReadOnly \
  --external-id "$EXTERNAL_ID" --account 111111111111 --region us-east-1 --out - \
  | simple-change timeline ingest --in - --raw copy
```

**2. See who changed what.**

```bash
simple-change timeline show --entity arn:aws:s3:::example-bucket    # one resource's history, with who and how sure
simple-change timeline attribute --out attribution.jsonl            # one JSON line per change: actor, confidence, evidence, ClickOps
```

**3. Open the web UI.**

```bash
simple-change serve    # then open http://127.0.0.1:8080/
```

It listens on loopback by default and re-reads the store as a running ingest saves, so results show while a backfill is still reading. It opens on the list of changed resources, with filters, a chart of changes over time, and CSV export; a resource's page shows its timeline of changes and who made each. "Unexplained" in the sidebar lists the changes nobody can be linked to, or linked only weakly, or made in the console. The pages without JavaScript are under `/classic/`: every change there shows the resource ARN and the caller ARN the CloudTrail record gives before anything SimpleChange infers, and links to `/classic/changes`, which lists everything one identity changed (every session of a role together) or everything that happened to one resource, explained or not. The API is under `/sec/change/` ([docs/openapi.json](docs/openapi.json)); the web UI's own API is `/api/v2/` ([ADR-0018](docs/adr/0018-web-ui-uses-javascript.md)). To say which resources are managed in Terraform, list your states in `.simple-change/config.json` ([docs/config.md](docs/config.md)). Every command and flag: [docs/cli.md](docs/cli.md).

<a id="local"></a>
## 🔒 Your data stays local

> [!IMPORTANT]
> **Your CloudTrail records, timeline and run log never leave your machine.** No account, no SaaS, no data upload.

- Everything SimpleChange stores is in `.simple-change/` (or the paths you pass): the timeline store `simplechange.db` (a SQLite file, mode 0600), the fingerprint key (mode 0600), and a run log.
- The run log, `.simple-change/telemetry.jsonl`, is one JSON line per command with counters and timings, so you can see what a run did. Every field is documented in [docs/telemetry.md](docs/telemetry.md). It stays on your disk; `--telemetry off` turns it off.
- SimpleChange connects to your AWS account only when you run `backfill`, list an `s3://` Terraform state, or open the raw record of a change whose record points at S3 (read from S3, or ingested from a local copy with `--logs-at`): one `GetObject` for that file, two if the bucket is in another region, from `serve` or `timeline raw`. With `--raw copy` the record is stored and nothing is fetched. It connects to Postgres only when you set a database URL. All of these are yours. A SQLite database is a local file and connects to nothing.
- Release binaries check once per run for a newer version: one `GET` that sends only `simple-change/<version> (<os>/<arch>)`, nothing about your data, with a 1-second timeout and at most one notice a day on stderr. Turn it off with `SIMPLE_CHANGE_NO_UPDATE_CHECK=1`, `DO_NOT_TRACK=1` or `"update_check": false` in the config file; it is off when `CI` is set, and builds from source never check ([ADR-0007](docs/adr/0007-update-check.md)).
- The web UI is self-contained: its scripts, styles and fonts are built into the binary and served by it, with no requests to other hosts and no inline scripts (its Content-Security-Policy allows only `'self'`).
- It only reads from AWS. It never asks for, or uses, write permissions.

<a id="architecture"></a>
## 🏗️ How it works

One binary, `simple-change`, with its code in `internal/`. Ingest writes facts to the timeline store, a SQLite file by default; everything else (lifetimes, before values, attribution, the Unexplained index) is derived when the state is read.

```mermaid
flowchart LR
  inp["📥 Files or stdin<br/>JSONL · JSON document<br/>LookupEvents · EventBridge · gzip"]
  ing["⚙️ timeline ingest<br/>ingest · cloudtrail · normalize<br/>reviewed rule set"]
  st[("🗂️ Timeline store<br/>.simple-change/simplechange.db (SQLite)<br/>rows · coverage · STS sessions")]
  tl["🕰️ Timeline view<br/>lifetimes · before values"]
  tf[("📝 Terraform state index<br/>ARN → address")]
  attr["🕵️ Attribution engine"]
  ux["🔎 Unexplained index"]
  srv["🖥️ serve<br/>web UI + API"]
  cli["⌨️ timeline show · attribute · find · raw"]
  exp["📤 timeline export<br/>SimpleEvents predictions"]
  tel[("📊 telemetry.jsonl<br/>one line per run")]
  inp --> ing --> st
  st --> tl --> cli
  tl --> exp
  st --> attr
  tf --> attr
  attr --> cli
  attr --> ux --> srv
  ing --> tel
  class inp src
  class ing,attr hi
  class tl,ux,cli,exp mod
  class st,tf,tel store
  class srv ui
  classDef mod fill:#eef2ff,stroke:#6366f1,color:#1e1b4b,stroke-width:1px
  classDef hi fill:#6366f1,stroke:#312e81,color:#ffffff,stroke-width:3px
  classDef topic fill:#ecfeff,stroke:#0891b2,color:#083344
  classDef store fill:#f0fdf4,stroke:#16a34a,color:#052e16
  classDef src fill:#fff7ed,stroke:#ea580c,color:#431407
  classDef gate fill:#fef2f2,stroke:#dc2626,color:#450a0a
  classDef ui fill:#fdf4ff,stroke:#c026d3,color:#4a044e
```

### How attribution decides

The engine (`internal/attrib`) tries its rules in order, and the first that matches decides. The full rule table is generated from the code: [docs/attribution-rules.md](docs/attribution-rules.md); why it works this way: [docs/attribution.md](docs/attribution.md). Separately, every write gets its path and flags: ClickOps from the console signal in the record, managed and planned in code from the Terraform state index.

```mermaid
flowchart TD
  e(["✍️ Event"]) --> svc{"AWS service, root,<br/>or a session of a<br/>configured platform role?"}
  svc -->|yes| h0["⚙️ Service · root · platform role · high<br/>aws_service · root · platform_role"]
  svc -->|no| sso{"Identity Center session?<br/>role under /aws-reserved/sso.amazonaws.com/<br/>or onBehalfOf in the record"}
  sso -->|yes| h1["👤 Person · high<br/>sso_session"]
  sso -->|no| fed{"Key issued by AssumeRoleWithWebIdentity<br/>or AssumeRoleWithSAML, record read?"}
  fed -->|"GitHub Actions token"| h2["📦 Repo + ref · high<br/>github_oidc"]
  fed -->|SAML| h3["👤 SAML subject · high<br/>saml_session"]
  fed -->|"other OIDC provider"| m0["🤖 Provider + subject · medium<br/>web_identity"]
  fed -->|no| chain{"Key issued by AssumeRole,<br/>record read?"}
  chain -->|yes| m1["🔗 Walk to the caller, up to 5 hops<br/>at most medium · role_chain"]
  chain -->|no| gh{"GitHub OIDC session,<br/>issuing record not read?"}
  gh -->|"session name gha@owner@repo@commit"| m2["📦 Repo + commit · medium<br/>github_session_name"]
  gh -->|"any other session name"| m3["🤖 CI role · medium<br/>ci_role"]
  gh -->|no| iamu{"IAM user with an<br/>owner or email tag?"}
  iamu -->|yes| l["🔑 Person · low<br/>iam_user_owner_tag"]
  iamu -->|no| n["❓ Unattributed, with a reason<br/>shown, never hidden"]
  w(["✍️ Successful write"]) --> co{"Console signal?<br/>sessionCredentialFromConsole,<br/>S3 console referrer, console<br/>user agent on older records, or an<br/>Identity Center session in a browser"}
  co -->|yes| flag["🚩 ClickOps"]
  flag --> tfc{"Resource in the<br/>Terraform state index?"}
  tfc -->|yes| cc["🚩 ClickOps on code<br/>with its Terraform address"]
  w --> ci{"Made by CI?<br/>a repo or a CI role"}
  ci -->|yes| tfp{"Resource in the<br/>Terraform state index?"}
  tfp -->|yes| pl["📝 Planned in code"]
  tfp -->|"account no state covers"| unk["❔ Unknown"]
  classDef hi fill:#6366f1,stroke:#312e81,color:#ffffff
  classDef good fill:#f0fdf4,stroke:#16a34a,color:#052e16
  classDef mid fill:#fefce8,stroke:#ca8a04,color:#422006
  classDef bad fill:#fef2f2,stroke:#dc2626,color:#450a0a
  class e,w hi
  class h0,h1,h2,h3,pl good
  class m0,m1,m2,m3,l,unk mid
  class n,flag,cc bad
```

The engine decides only from the records it has read. A role session whose only identity is the session name the caller chose is unattributed (`self_asserted_session_name`), never a low-confidence guess.

Runs as one binary: `simple-change timeline ingest` writes the timeline into a SQLite file (`.simple-change/simplechange.db`, created on first ingest, [docs/sqlite.md](docs/sqlite.md)), and `simple-change serve` serves the web UI and its API from it. No database server, queue or search cluster is needed; Postgres ([docs/postgres.md](docs/postgres.md)) is optional, for a store several machines share.

<a id="contract"></a>
## 🔌 Contract

| | Topic / interface | What |
|---|---|---|
| ⬅️ In | Files or stdin | CloudTrail as JSON lines, a JSON document (a CloudTrail log file or a LookupEvents response) or EventBridge events, plain or gzip (`--in path`, `--in -`) |
| ⬅️ In | Terraform state (read-only) | Which resources are managed in code: local files or `s3://` (GetObject only), listed in `.simple-change/config.json` ([docs/config.md](docs/config.md)) |
| ➡️ Out | Web UI and API | `simple-change serve`: the web UI at `/` (changed resources, their timelines, and the unexplained changes; [ADR-0018](docs/adr/0018-web-ui-uses-javascript.md)), the pages without JavaScript under `/classic/`, the API under `/sec/change/` ([docs/openapi.json](docs/openapi.json)). What, who, how sure, when, why it is unexplained |
| ➡️ Out | JSON lines | `timeline attribute` (who, path, confidence, evidence, ClickOps and planned-in-code flags per event), `timeline export` (SimpleEvents predictions format, with each change linked to the person or Kubernetes service account behind it when the log proves it; [docs/attribution.md](docs/attribution.md#kubernetes-service-accounts)) |

<a id="scope"></a>
<a id="timeline"></a>
## 🕰️ Entity change timeline

The timeline follows [ADR-0003](docs/adr/0003-entity-change-timeline.md): rows store facts only, and lifetimes (incarnations), before values and the person behind an actor are derived when reading.

```bash
go run ./cmd/simple-change timeline ingest --in events.jsonl     # CloudTrail JSONL, as SimpleEvents writes it
simple-events generate --sources aws=1 --out - | simple-change timeline ingest --in -   # or a pipe: JSONL on stdin, gzip detected
simple-change timeline ingest --in - --stdin-format json < CloudTrail_log.json         # one CloudTrail document on stdin
simple-events generate --sources aws=1 --rate 200 --out - | simple-change timeline ingest --in - --checkpoint 30s   # live: saves every 30s; Ctrl-C keeps what was read (exit 130), rerun to resume
go run ./cmd/simple-change timeline show --entity arn:aws:s3:::example-bucket --all
go run ./cmd/simple-change timeline export --out pred.jsonl      # SimpleEvents timeline predictions format
go run ./cmd/simple-change timeline find --fp fp:3f9c            # every change that set the secret with this fingerprint
```

**Reading the timeline.** `timeline show` prints a compact view by default and everything with `--verbose` (`-v`). Both read the same derived view; `--json` and `timeline export` are unchanged by either. The sample below is a reviewed golden file (`internal/cli/testdata/golden/values-*.txt`, synthetic records; the `.verbose.txt` files beside it show `--verbose`).

```text
lifetime 1 of 1: created 2026-10-25T00:00:00Z, deleted 2026-10-25T00:00:04Z
  2026-10-25T00:00:00Z  create   CreateRole
      by arn:aws:sts::111111111111:assumed-role/ci-deploy/pipeline-run  [suggestion pipeline-run, low, self-asserted: the caller chose this session name]
      assumeRolePolicyDocument = {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeR…(127 bytes)
  2026-10-25T00:00:03Z  4 changes in the same second (order unknown):
    update   AttachRolePolicy
        attachedPolicies + arn:aws:iam::aws:policy/ReadOnlyAccess
    update   AttachRolePolicy
        attachedPolicies + arn:aws:iam::aws:policy/SecurityAudit
    update   DetachRolePolicy
        attachedPolicies - arn:aws:iam::aws:policy/ReadOnlyAccess
    update   UpdateAssumeRolePolicy
        assumeRolePolicyDocument: {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeR…(127 bytes) -> {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:Assu…(130 bytes)  (+1 statement, -1 statement)
  2026-10-25T00:00:04Z  delete   DeleteRole
```

- **Values, not references.** A set reads `path: before -> after`; a collection change reads `path + member` or `path - member`; a value a create states reads `path = value`. The before is the value the earlier row left, looked up when printing. When the log cannot order same-second writes it is `one of A | B` (the distinct candidate values). A value the record does not carry reads `value not in the log`; a before lost to a coverage gap or to a lifetime that began before our first record says so. A secret never prints, and is never stored: see **Secret values** below.
- **One line per value.** JSON values print compacted; a policy that AWS sends as a JSON string prints as the document. In the default view a value longer than 120 bytes is cut and ends with `…(N bytes)`, the full length. When both sides of a change are policy documents, the line ends with the statements added and removed. Control characters in a value are escaped.
- **Actor once.** `by <identity> [resolution]` prints on the first row of a lifetime and again only when the actor or its resolution changes.
- **Same second, one note.** Consecutive rows of a lifetime that share a second the log cannot order (flag `order_ambiguous`) print under one `N changes in the same second (order unknown)` heading, in no meaningful order.
- **`--verbose`** prints each row in full: the actor and its identity fields and resolution reason on every row, `source_event_id`, account, region, event class, observed time, ingest mode and rule-set version, `raw_ref`, flags, the before's source event id or candidate event ids with its reason, untruncated values, and the incarnation id of each lifetime. Use it to check a line of the default view against the record.

**Calls with no detailed rule.** The [rule set](docs/aws-cloudtrail-rules.md) lists the calls it understands. A successful management write it does not list is still kept, as a row of entity type `no_rule` on each resource the record names (or on the call itself when it names none): it shows when, who and which call, and says plainly that what changed is not known. A short, reviewed ignore list keeps agent heartbeats such as SSM `UpdateInstanceInformation` out; `ignored_calls.add` and `ignored_calls.keep` in the [config file](docs/config.md) change it for a deployment, and `timeline ingest` prints the ignored calls by name and count. The ingest summary line counts both ([ADR-0011](docs/adr/0011-writes-with-no-rule.md)).

**Writes that made no change are shown, not hidden.** Some records that may be writes still produce no row: failed calls, records without a `readOnly` flag, AWS service events, and calls no resource could be named from. Each is stored once per event with its reason, and the classic Unexplained page (`/classic/unexplained`) shows, beside its headline, how many there are, why, and the most frequent call names; the API returns the same under `progress.not_stored`, and `counts.no_rule` says how many changes have no detailed rule. Data events and the reviewed ignore list are named on the page as not counted ([ADR-0012](docs/adr/0012-show-writes-that-made-no-change.md)).

**Secret values.** A change whose value comes from a secret field (`secret_fields` in the rule set, or a change marked `"secret": true`) stores a hint in place of the value, and the view prints that hint: `password: <secret: 30 chars, ghp_…a1b2, fp:1078…>`. A value of 20 characters or more shows its first and last 4; one of 12 to 19 shows its last 4; a shorter one (a password, a PIN) shows its length only. `--verbose` prints the whole fingerprint; `timeline find --fp` lists every change that set a value with that fingerprint (any prefix of 4 or more hex characters matches), so you can ask where else a leaked secret was used. `--json` carries the stored hint as the change's `after`, `{"secret":true,"len":30,"hint":"ghp_…a1b2","fp":"fp:1078a3c45e1f9b20"}` with `"secret":true` on the change; `timeline export` carries no values at all. The fingerprint is keyed per install (`SIMPLE_CHANGE_FP_KEY`, else a key generated into `fingerprint.key` beside the state, mode 0600), so fingerprints from two installs do not match. Why it works this way, and what a hint still gives away: [docs/secret-hints.md](docs/secret-hints.md).

**The CloudTrail record behind a change.** Every change in the web UI links to its raw record, and every change on the classic pages to "View raw CloudTrail record" (`/classic/events/{id}/raw`; as JSON at `GET /sec/change/events/{id}/raw`), and `simple-change timeline raw --event <id>` prints it: the record as CloudTrail logged it and where SimpleChange read it (`file#L12`, `s3://bucket/key#3`). SimpleChange stores a short summary of each record (source IP, user agent, main request fields) and reads the full one back from the log file or S3 object when you open it, so it needs that file, or `s3:GetObject` on the bucket, then; without it the view shows the summary and says why. To keep full copies instead (piped input, offline use, logs deleted early), ingest with `--raw copy` or set `raw_records.mode` in the [config file](docs/config.md). For log files copied from S3, `--logs-at DIR=s3://bucket/prefix` points records back at the bucket. Before a record is stored or shown, every field that can hold a secret is replaced: secret fields at any depth get the same hint as above; Lambda `environment`, `environmentVariables`, EC2 `userData`, a Step Functions execution's `input` and an SSM command's `parameters` become `{"simplechange_redacted":"value not stored"}` whatever they hold; and values shaped like secrets inside any string (a token, a password in a URL, a private key) are cut out ([docs/secret-hints.md](docs/secret-hints.md)). `--no-redact` turns this off for a store meant to hold secrets. A summary takes about 0.5 KB per change in the database and a full copy about 0.8 KB; reads, dropped writes and ignored calls keep neither, and both go with their change (`db prune`, re-normalize). What is kept: [ADR-0017](docs/adr/0017-record-summary-and-pointer.md); what is replaced and why: [ADR-0016](docs/adr/0016-raw-cloudtrail-record-per-change.md).

The 120-byte cut is a display choice, not a rule: it lives in the renderer (`valueWidth`) and `--verbose` turns it off.

**Coverage.** A `before` value is only shown as known when every stream that can write the entity was read without a gap in between. By default each input file claims, for each account, region and event class, the span from its earliest to its latest eventTime. The files of one ingest run join into one claim per account where the next file starts no later than the previous one ends plus the widest gap between two events of that account that either file already spans inside: such a boundary is no evidence of a missing file. A wider boundary is a real gap and is never claimed, so an October file and a December file still say nothing about November. Within a file a region's first event can come late, which under-claims; when you know the span your inputs fully cover, for example an S3 export of whole days, pass it with `--window-from` and `--window-to`. A trail stopped with `StopLogging` or removed with `DeleteTrail` is a gap for every entity in that account, from the stop to its next `StartLogging` (or with no end), unless something shows the account was still recorded: another trail of the account logging over the whole window, events of the account inside it, or events from before the stopped trail was created. The log does not say which trail feeds the store, so without such evidence the window stays a gap: a before across it, or a tie in the second it ends, is unknown with reason `coverage_gap`.

State lives in `.simple-change/simplechange.db`, a single SQLite file on a local disk ([docs/sqlite.md](docs/sqlite.md)): the first `timeline ingest` (or `serve`) creates it, mode 0600, and brings its tables up to date, and every later command reads it, with batched writes and a `db prune` that shrinks the file. Each run appends a telemetry line to `.simple-change/telemetry.jsonl`. `SIMPLE_CHANGE_DATABASE_URL` (or `--db`) picks another store by its scheme: `sqlite:///path/to/file.db` for a SQLite file elsewhere, `postgres://...` for Postgres, with monthly partitions and one writer per organisation, for a store several machines share ([docs/postgres.md](docs/postgres.md)); run `simple-change db migrate` on a store named this way first. **Upgrading from v0.2 or earlier:** those versions kept the timeline in a JSONL snapshot, `.simple-change/timeline.jsonl`. Commands now refuse to start while that file exists and `simplechange.db` does not, and say what to run: `simple-change db import --from .simple-change/timeline.jsonl` copies it into the SQLite store once ([docs/sqlite.md](docs/sqlite.md#moving-from-the-jsonl-snapshot)). `--db jsonl` keeps using the snapshot instead: it is rewritten whole on every ingest, so it suits one account or a small organisation (above about 100,000 stored changes, adding even 100 records takes more than 2 seconds and about 350 MB of memory, growing linearly; [ADR-0015](docs/adr/0015-prune-unused-sessions.md#jsonl-size-limit)). An ingest into the snapshot holds an exclusive lock on `<state>.lock` while it rewrites it. STS sessions that no stored change uses are deleted at the end of each run once they expired more than `--session-grace` (default 24h) before the newest event, so read-only role traffic does not fill the store; the full cleanup pass runs only once the store holds a quarter more sessions than the last full pass kept, so an hourly ingest usually skips it ([ADR-0015](docs/adr/0015-prune-unused-sessions.md)). `timeline ingest` parses files on several workers (`--workers`); on SQLite it uses a 256 MiB page cache (`--sqlite-cache-mb`) and moves STS sessions into their indexes in batches (`--sqlite-session-batch`) ([docs/sqlite.md](docs/sqlite.md#connections-and-writes)). `--skip-damaged` reads past a damaged log file instead of stopping, names it, and claims no coverage for it. **Upgrading from v0.3:** the next `timeline ingest`, `serve`, `db import` or `db migrate` on the default store, or `simple-change db migrate` on a SQLite file named by URL, rebuilds the session and raw-record tables, which needs free disk space of up to twice their size; until then reading commands stop and ask for `db migrate`. On Postgres, `db migrate` converts the sessions in place (free disk space of about twice the session data) and builds new indexes, and holds ingest and backfill writes while it does, so run it when no ingest or backfill is running ([docs/postgres.md](docs/postgres.md#unused-sessions)). Each change now keeps a summary of its CloudTrail record and a pointer to the log file by default, instead of a full copy; pass `--raw copy` to keep full copies (see below). References, generated by `go generate ./...`: [CLI](docs/cli.md), [config file](docs/config.md), [CloudTrail rule set](docs/aws-cloudtrail-rules.md), [telemetry fields](docs/telemetry.md).

**Managed in code.** List your Terraform states (local files or `s3://` backends, read-only) in `.simple-change/config.json` ([docs/config.md](docs/config.md)), and attribution says which changed resources are declared in Terraform, at what address. A console change to one of them is flagged as ClickOps on code. Without a config, managed in code stays `unknown`.

**Checks.** `make check` runs every self-contained CI gate (gofmt, vet, golangci-lint, `go test -race -cover`, generated docs up to date), and `make web-check` the web UI's (lint, the API against its schemas, a rebuild equal to the embedded build); the fixtures in `fixtures/cloudtrail` drive a golden end-to-end test. CI additionally runs the ground-truth harness as its own job (ADR-0004; see below) against a pinned SimpleEvents build — a required gate, kept out of `make check` because it needs the SimpleEvents binary. `make bench` compares ingest with telemetry on and off. The Postgres integration tests run when `SIMPLE_CHANGE_TEST_DATABASE_URL` names a throwaway server and are skipped otherwise ([docs/postgres.md](docs/postgres.md#running-the-integration-tests)); CI runs them against a Postgres service container. The SQLite tests need nothing and always run; CI runs the harness on the default SQLite store and on the JSONL snapshot ([docs/sqlite.md](docs/sqlite.md#tests)).

**Ground-truth harness.** `make harness SIMPLE_EVENTS_BIN=/path/to/simple-events` generates a fixed-seed corpus with every SimpleEvents change story, runs ingest and export (in file order and in reverse), scores the result with `simple-events score-timeline`, and fails on any wrong merge, wrong lifetime, wrong before value or missed row, and on any wrong, self-asserted or missing actor link. It needs a SimpleEvents build with `score-timeline` (v0.2.0 or later) and is skipped without one; a `SIMPLE_EVENTS_BIN` that does not run is an error. SimpleEvents writes no version into its truth, so the harness detects the format. The v0.2.0 truth has three known defects: it links an AWS actor to a person from an `AWSReservedSSO_` role and session name with no `userIdentity.onBehalfOf` in the record, names a lifetime whose create is not in the stream `pre-window` instead of `unknown-start:<first row>`, and gives a known before to two policy writes in one CloudTrail second. On that format the harness counts the differences those defects explain, requires the scorer's counts to equal them exactly, and gates everything else as usual; truth in the current format ([ADR-0003](docs/adr/0003-entity-change-timeline.md)) is gated in full. A truth field the harness does not know fails the run with a message that names it. `make harness-all` (`scripts/harness-all.sh`) builds the releases it must pass on from a SimpleEvents checkout (`SIMPLE_EVENTS_SRC`) and runs the harness on each, plus any built binaries in `SIMPLE_EVENTS_BINS`, with one PASS/FAIL line per build. Only AWS truth rows are scored; other sources' rows are reported per story as not covered. Each run appends one line to `out/timeline-score.jsonl` (override with `TIMELINE_SCORE_OUT`).

**Declared truth against the rules, per call.** SimpleEvents declares, per API call, the timeline row a successful call writes (`change:` in its provider schemas: the entity, the verb, and for an update the path and op). `make harness-crosscheck SIMPLE_EVENTS_BIN=...` compares each declaration with SimpleChange's rule for the same call and fails on any difference in subject type, verb, path or op, or on a declared call SimpleChange has no change rule for. The schemas are read from the build's source: `SIMPLE_EVENTS_SRC_DIR`, or else the module version a `go install`ed binary records. CI runs it before the scoring steps. `make harness-sweep` checks the same thing on output: it matches every scored AWS truth row with SimpleChange's row for the same event and entity, compares verb, paths and ops, prints a per-call table (truth rows, matched, verb or path/op mismatched, missing on either side) and fails on any difference. `make harness-all` runs both on every build and prints both tables. Each run appends one JSON record, with its inputs (commit, SimpleEvents version, schema files and their SHA-256, generate arguments, machine) and its counts per call and in total, to `out/truth-crosscheck.jsonl` or `out/truth-sweep.jsonl` (override with `CROSSCHECK_OUT`, `SWEEP_OUT`).

**Real-log replay.** `scripts/replay-sandbox.sh` replays a saved real-AWS sandbox run (CloudTrail files from a lab account, plus the run's answer key and scorers) through this checkout, and fails when recall drops below the recorded value or any before or order flag is wrong. The real logs are never committed here: the script only points at them, through `SANDBOX_RAW` and `SANDBOX_DIR`, both required (see the script header).

<a id="contributing"></a>
## 🤝 Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md): building, `make check`, tests, the ground-truth harness and fixture rules. Security issues go through [SECURITY.md](SECURITY.md), not a public issue. Licensed under [Apache-2.0](LICENSE).
