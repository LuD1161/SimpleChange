<div align="center">

<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/brand/logo-light.svg">
    <img src="docs/brand/logo-light.svg" alt="SimpleChange" height="64">
  </picture>
</h1>


### Who changed what, and was it planned?

Point it at your CloudTrail and see which changes nobody can explain.

![status](https://img.shields.io/badge/status-pre--alpha-f97316?style=for-the-badge) ![input](https://img.shields.io/badge/input-AWS%20CloudTrail-0891b2?style=for-the-badge) ![lang](https://img.shields.io/badge/lang-Go-00ADD8?style=for-the-badge)

[Install](#install) · [What it does](#what-it-does) · [Architecture](#architecture) · [Contract](#contract) · [Contributing](#contributing)

</div>

---

> [!NOTE]
> **Pre-alpha, AWS only.** The `simple-change` binary works on CloudTrail records you already have: it builds an entity change timeline, says who made each change and how sure it is, flags console changes (ClickOps), reads Terraform state to say which resources are managed in code, and serves the Unexplained changes page and its API. It does not connect to an AWS account or read an S3 trail by itself: you give it the records, as files or on stdin.

<a id="install"></a>
## 📦 Install

```bash
curl -fsSL https://raw.githubusercontent.com/LuD1161/SimpleChange/main/install.sh | sh
```

The script downloads the release archive for your OS and CPU from GitHub Releases, checks it against the release's `checksums.txt`, and installs `simple-change` into `/usr/local/bin` when that folder is writable, else `~/.local/bin`. It never runs sudo. Set `SIMPLE_CHANGE_INSTALL_DIR` to choose the folder, and `SIMPLE_CHANGE_VERSION=0.1.0` to pin a version. `checksums.txt` is signed with cosign (keyless), and each archive comes with an SBOM. To check the signature yourself:

```bash
cosign verify-blob checksums.txt --certificate checksums.txt.pem --signature checksums.txt.sig \
  --certificate-identity-regexp '^https://github.com/LuD1161/SimpleChange/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

With Go 1.27 or later you can also build from source:

```bash
go install github.com/LuD1161/SimpleChange/cmd/simple-change@latest
```

Then: `simple-change timeline ingest --in cloudtrail.jsonl` and `simple-change serve`. Changes per release: [CHANGELOG.md](CHANGELOG.md).

<a id="what-it-does"></a>
## ✨ What it does

- **Reads CloudTrail you already have:** files or stdin, as JSON lines, a JSON document (a CloudTrail log file or a LookupEvents response) or EventBridge events, plain or gzip. Ingest needs no AWS credentials.
- **Entity change timeline:** each resource's lifetimes, changes, values and before values, derived when read ([below](#timeline)). Secret values are never stored, only a hint.
- **Attribution with confidence:** an ordered list of rules where the first match decides. An IAM Identity Center session names a person and a GitHub Actions OIDC session names a repo and ref, both at high confidence; weaker evidence gives medium or low. Every result lists its evidence.
- **ClickOps and planned in code:** every write that carries a console signal is flagged as ClickOps. With Terraform states configured, a console write to a resource in state is ClickOps on code, and a CI write to one is planned in code.
- **Unattributed is a first-class result**, never hidden, and always carries a reason. `simple-change serve` shows `% unexplained` as the headline number, coverage per account and region, and the time to the first unexplained change.

<a id="architecture"></a>
## 🏗️ Architecture

One binary, `simple-change`, with its code in `internal/`. Ingest writes facts to a snapshot file; everything else (lifetimes, before values, attribution, the Unexplained index) is derived when the state is read.

```mermaid
flowchart LR
  inp["📥 Files or stdin<br/>JSONL · JSON document<br/>LookupEvents · EventBridge · gzip"]
  ing["⚙️ timeline ingest<br/>ingest · cloudtrail · normalize<br/>reviewed rule set"]
  st[("🗂️ Timeline snapshot<br/>.simple-change/timeline.jsonl<br/>rows · coverage · STS sessions")]
  tl["🕰️ Timeline view<br/>lifetimes · before values"]
  tf[("📝 Terraform state index<br/>ARN → address")]
  attr["🕵️ Attribution engine"]
  ux["🔎 Unexplained index"]
  srv["🖥️ serve<br/>Unexplained page + API"]
  cli["⌨️ timeline show · attribute · find"]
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
  w(["✍️ Successful write"]) --> co{"Console signal?<br/>sessionCredentialFromConsole,<br/>S3 console referrer, or console<br/>user agent on older records"}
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

Runs as one binary: `simple-change timeline ingest` writes a JSONL state file (`.simple-change/timeline.jsonl`), and `simple-change serve` serves the Unexplained changes page and its API from it. No database, queue or search cluster.

<a id="contract"></a>
## 🔌 Contract

| | Topic / interface | What |
|---|---|---|
| ⬅️ In | Files or stdin | CloudTrail as JSON lines, a JSON document (a CloudTrail log file or a LookupEvents response) or EventBridge events, plain or gzip (`--in path`, `--in -`) |
| ⬅️ In | Terraform state (read-only) | Which resources are managed in code: local files or `s3://` (GetObject only), listed in `.simple-change/config.json` ([docs/config.md](docs/config.md)) |
| ➡️ Out | Unexplained changes page and API | `simple-change serve`: the page at `/unexplained`, the API under `/sec/change/` ([docs/openapi.json](docs/openapi.json)). Grouped by resource: what, who, how sure, when, why it is unexplained |
| ➡️ Out | JSON lines | `timeline attribute` (who, path, confidence, evidence, ClickOps and planned-in-code flags per event), `timeline export` (SimpleEvents predictions format) |

<a id="scope"></a>
## 🎯 Scope

<table>
<tr><th>Does</th><th>Doesn't</th></tr>
<tr><td valign="top">

- ✅ Explains changes
- ✅ Says how sure it is
- ✅ Shows what it couldn't explain

</td><td valign="top">

- 🚫 Judge posture (whether a setting is secure)
- 🚫 Raise alerts

</td></tr>
</table>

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

**Secret values.** A change whose value comes from a secret field (`secret_fields` in the rule set, or a change marked `"secret": true`) stores a hint in place of the value, and the view prints that hint: `password: <secret: 30 chars, ghp_…a1b2, fp:1078…>`. A value of 20 characters or more shows its first and last 4; one of 12 to 19 shows its last 4; a shorter one (a password, a PIN) shows its length only. `--verbose` prints the whole fingerprint; `timeline find --fp` lists every change that set a value with that fingerprint (any prefix of 4 or more hex characters matches), so you can ask where else a leaked secret was used. `--json` carries the stored hint as the change's `after`, `{"secret":true,"len":30,"hint":"ghp_…a1b2","fp":"fp:1078a3c45e1f9b20"}` with `"secret":true` on the change; `timeline export` carries no values at all. The fingerprint is keyed per install (`SIMPLE_CHANGE_FP_KEY`, else a key generated into `fingerprint.key` beside the state, mode 0600), so fingerprints from two installs do not match. Why it works this way, and what a hint still gives away: [docs/secret-hints.md](docs/secret-hints.md).

The 120-byte cut is a display choice, not a rule: it lives in the renderer (`valueWidth`) and `--verbose` turns it off.

**Coverage.** A `before` value is only shown as known when every stream that can write the entity was read without a gap in between. By default each input file claims, for each account, region and event class, the span from its earliest to its latest eventTime. The files of one ingest run join into one claim per account where the next file starts no later than the previous one ends plus the widest gap between two events of that account that either file already spans inside: such a boundary is no evidence of a missing file. A wider boundary is a real gap and is never claimed, so an October file and a December file still say nothing about November. Within a file a region's first event can come late, which under-claims; when you know the span your inputs fully cover, for example an S3 export of whole days, pass it with `--window-from` and `--window-to`. A trail stopped with `StopLogging` or removed with `DeleteTrail` is a gap for every entity in that account, from the stop to its next `StartLogging` (or with no end), unless something shows the account was still recorded: another trail of the account logging over the whole window, events of the account inside it, or events from before the stopped trail was created. The log does not say which trail feeds the store, so without such evidence the window stays a gap: a before across it, or a tie in the second it ends, is unknown with reason `coverage_gap`.

State lives in `.simple-change/timeline.jsonl`. An ingest holds an exclusive lock on `<state>.lock` while it reads, changes and rewrites the snapshot, so concurrent ingests into one state wait for each other instead of dropping rows. The new snapshot is synced to disk before it replaces the old one. Each run appends a telemetry line to `.simple-change/telemetry.jsonl`. With `SIMPLE_CHANGE_DATABASE_URL` set, the timeline lives in Postgres instead, with monthly partitions, batched writes and one writer per organisation ([docs/postgres.md](docs/postgres.md)); run `simple-change db migrate` first. References, generated by `go generate ./...`: [CLI](docs/cli.md), [config file](docs/config.md), [CloudTrail rule set](docs/aws-cloudtrail-rules.md), [telemetry fields](docs/telemetry.md).

**Managed in code.** List your Terraform states (local files or `s3://` backends, read-only) in `.simple-change/config.json` ([docs/config.md](docs/config.md)), and attribution says which changed resources are declared in Terraform, at what address. A console change to one of them is flagged as ClickOps on code. Without a config, managed in code stays `unknown`.

**Checks.** `make check` runs every self-contained CI gate (gofmt, vet, golangci-lint, `go test -race -cover`, generated docs up to date); the fixtures in `fixtures/cloudtrail` drive a golden end-to-end test. CI additionally runs the ground-truth harness as its own job (ADR-0004; see below) against a pinned SimpleEvents build — a required gate, kept out of `make check` because it needs the SimpleEvents binary. `make bench` compares ingest with telemetry on and off. The Postgres integration tests run when `SIMPLE_CHANGE_TEST_DATABASE_URL` names a throwaway server and are skipped otherwise ([docs/postgres.md](docs/postgres.md#running-the-integration-tests)); CI runs them against a Postgres service container.

**Ground-truth harness.** `make harness SIMPLE_EVENTS_BIN=/path/to/simple-events` generates a fixed-seed corpus with every SimpleEvents change story, runs ingest and export (in file order and in reverse), scores the result with `simple-events score-timeline`, and fails on any wrong merge, wrong lifetime, wrong before value or missed row, and on any wrong, self-asserted or missing actor link. It needs a SimpleEvents build with `score-timeline` (v0.2.0 or later) and is skipped without one; a `SIMPLE_EVENTS_BIN` that does not run is an error. SimpleEvents writes no version into its truth, so the harness detects the format. The v0.2.0 truth has three known defects: it links an AWS actor to a person from an `AWSReservedSSO_` role and session name with no `userIdentity.onBehalfOf` in the record, names a lifetime whose create is not in the stream `pre-window` instead of `unknown-start:<first row>`, and gives a known before to two policy writes in one CloudTrail second. On that format the harness counts the differences those defects explain, requires the scorer's counts to equal them exactly, and gates everything else as usual; truth in the current format ([ADR-0003](docs/adr/0003-entity-change-timeline.md)) is gated in full. A truth field the harness does not know fails the run with a message that names it. `make harness-all` (`scripts/harness-all.sh`) builds the releases it must pass on from a SimpleEvents checkout (`SIMPLE_EVENTS_SRC`) and runs the harness on each, plus any built binaries in `SIMPLE_EVENTS_BINS`, with one PASS/FAIL line per build. Only AWS truth rows are scored; other sources' rows are reported per story as not covered. Each run appends one line to `out/timeline-score.jsonl` (override with `TIMELINE_SCORE_OUT`).

**Real-log replay.** `scripts/replay-sandbox.sh` replays a saved real-AWS sandbox run (CloudTrail files from a lab account, plus the run's answer key and scorers) through this checkout, and fails when recall drops below the recorded value or any before or order flag is wrong. The real logs are never committed here: the script only points at them, through `SANDBOX_RAW` and `SANDBOX_DIR`, both required (see the script header).

<a id="contributing"></a>
## 🤝 Contributing

- Read [AGENTS.md](AGENTS.md) first; the house rules apply to every file, commit and issue.
- Significant choices get an ADR in [`docs/adr/`](docs/adr/).
- Every user-visible change adds a line under `## Unreleased` in [CHANGELOG.md](CHANGELOG.md); CI checks it on pull requests.
- Synthetic fixtures only: `@example.com`, AWS account `111111111111`.
- Security issues: see [SECURITY.md](SECURITY.md), not a public issue.
