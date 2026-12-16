<div align="center">

<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/brand/logo-light.svg">
    <img src="docs/brand/logo-light.svg" alt="SimpleChange" height="64">
  </picture>
</h1>


### Who changed what, and was it planned?

**The wedge.** Connect an AWS account and see unexplained changes within 30 minutes.

![status](https://img.shields.io/badge/status-pre--alpha-f97316?style=for-the-badge) ![milestone](https://img.shields.io/badge/milestone-M1-6366f1?style=for-the-badge) ![input](https://img.shields.io/badge/input-AWS%20CloudTrail-0891b2?style=for-the-badge) ![lang](https://img.shields.io/badge/lang-Go-00ADD8?style=for-the-badge) ![part of](https://img.shields.io/badge/part%20of-Simplified%20Security-111827?style=for-the-badge)

[What it does](#what-it-does) · [Where it fits](#where-it-fits) · [Architecture](#architecture) · [Contract](#contract) · [Roadmap](#roadmap) · [Contributing](#contributing)

</div>

---

> [!NOTE]
> **Pre-alpha, AWS only.** The `simple-change` binary works today on CloudTrail records you already have: it builds an entity change timeline, says who made each change and how sure it is, flags console changes (ClickOps), reads Terraform state to say which resources are managed in code, and serves the Unexplained changes page and its API. Not built yet: connecting an AWS account (a read-only role and a LookupEvents backfill through it), reading an S3 organization trail, a Postgres store, and publishing `sec.change.v1`.
>
> The design, decisions and task board live in the hub repo [SimpleSecurity](#). The hub is private for now and will be published later, so its links (design, ADRs, board) return 404 to public readers until then.

<a id="what-it-does"></a>
## ✨ What it does

- **Reads CloudTrail you already have:** files or stdin, as JSON lines, a JSON document (a CloudTrail log file or a LookupEvents response) or EventBridge events, plain or gzip. Ingest needs no AWS credentials.
- **Entity change timeline:** each resource's lifetimes, changes, values and before values, derived when read ([below](#timeline)). Secret values are never stored, only a hint.
- **Attribution with confidence:** an ordered list of rules where the first match decides. An IAM Identity Center session names a person and a GitHub Actions OIDC session names a repo and ref, both at high confidence; weaker evidence gives medium or low. Every result lists its evidence.
- **ClickOps and planned in code:** every write that carries a console signal is flagged as ClickOps. With Terraform states configured, a console write to a resource in state is ClickOps on code, and a CI write to one is planned in code.
- **Unattributed is a first-class result**, never hidden, and always carries a reason. `simple-change serve` shows `% unexplained` as the headline number, coverage per account and region, and the time to the first unexplained change.
- **Planned:** a 90-day backfill through CloudTrail `LookupEvents` across every region (T022), so a newly connected account shows results within minutes.

<a id="where-it-fits"></a>
## 🧭 Where it fits

SimpleChange is one of five modules of **Simplified Security**, an event-driven security platform: SimpleIAM, SimpleChange, SimpleCloudSecurity, SimpleDetect and SimpleRespond. Each module is useful on its own; together they turn every change in cloud, identity and code into context, detection and response. Modules talk **only** through `sec.*` topics and the shared envelope package (`packages/sec-envelope` in the design), never through each other's code or stores.

Each module reads its own inputs ([ADR-0003](#)): SimpleChange reads CloudTrail itself and depends on no other module. A shared live feed, `sec.events.v1`, is added only once two or more modules read the same source. Solid lines below exist today; dotted lines are planned.

```mermaid
flowchart LR
  ct["🌐 AWS CloudTrail<br/>files · stdin · gzip"]
  tfs["📝 Terraform state<br/>read-only"]
  own["🌐 Each module's own sources"]
  bus[["sec.events.v1<br/>later, for a shared live feed"]]
  iam["🔑 SimpleIAM"]
  chg["🔁 SimpleChange"]
  cld["☁️ SimpleCloudSecurity"]
  det["🎯 SimpleDetect"]
  rsp["🛡️ SimpleRespond"]
  act[["sec.actions.v1"]]
  ct --> chg
  tfs --> chg
  own -.-> iam & cld
  bus -.-> chg
  iam -.->|"sec.access.v1"| det
  chg -.->|"sec.change.v1"| det
  cld -.->|"sec.findings.v1"| det
  det -.->|"sec.alerts.v1"| rsp
  rsp -.-> act
  classDef mod fill:#eef2ff,stroke:#6366f1,color:#1e1b4b,stroke-width:1px
  classDef hi fill:#6366f1,stroke:#312e81,color:#ffffff,stroke-width:3px
  classDef topic fill:#ecfeff,stroke:#0891b2,color:#083344
  classDef store fill:#f0fdf4,stroke:#16a34a,color:#052e16
  classDef src fill:#fff7ed,stroke:#ea580c,color:#431407
  classDef gate fill:#fef2f2,stroke:#dc2626,color:#450a0a
  classDef ui fill:#fdf4ff,stroke:#c026d3,color:#4a044e
  class ct,tfs,own src
  class bus,act topic
  class iam,cld,det,rsp mod
  class chg hi
```

<a id="architecture"></a>
## 🏗️ Architecture

One binary, `simple-change`, with its code in `internal/`. Ingest writes facts to a snapshot file; everything else (lifetimes, before values, attribution, the Unexplained index) is derived when the state is read. Dotted boxes and lines are planned and not built yet.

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
  role["🔐 Read-only role +<br/>LookupEvents backfill"]
  s3["🪣 S3 org trail"]
  pg[("Postgres store")]
  out[["sec.change.v1"]]
  inp --> ing --> st
  st --> tl --> cli
  tl --> exp
  st --> attr
  tf --> attr
  attr --> cli
  attr --> ux --> srv
  ing --> tel
  role -.-> ing
  s3 -.-> ing
  st -.-> pg
  attr -.-> out
  class inp src
  class ing,attr hi
  class tl,ux,cli,exp mod
  class st,tf,tel store
  class srv ui
  class role,s3,pg,out plan
  classDef plan fill:#f9fafb,stroke:#9ca3af,color:#374151,stroke-dasharray:4 3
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

### Day-one success metrics

| Metric | Target |
|---|---|
| Time from connecting an account to the first unexplained change on screen | **< 30 min** |
| Write events attributed at medium confidence or better | tracked |
| % unexplained (ClickOps, unattributed, or attributed below the minimum confidence, medium by default) | tracked, shown on the page |
| Coverage per account and region, against the backfill window | tracked, gaps shown |

Runs standalone today as one binary: `simple-change timeline ingest` writes a JSONL state file (`.simple-change/timeline.jsonl`), and `simple-change serve` serves the Unexplained changes page and its API from it. No database, Temporal, Kafka or search cluster. The planned `change-lite` install profile adds a Postgres store (T021, T025; not built yet).

<a id="contract"></a>
## 🔌 Contract

| | Topic / interface | What |
|---|---|---|
| ⬅️ In | Files or stdin | CloudTrail as JSON lines, a JSON document (a CloudTrail log file or a LookupEvents response) or EventBridge events, plain or gzip (`--in path`, `--in -`) |
| ⬅️ In | CloudTrail `LookupEvents` / S3 org trail | Planned: backfill through a read-only role (T020, T022, T023); not built yet |
| ⬅️ In | `sec.events.v1` | Later, only if several modules read the same live feed ([ADR-0003](#)) |
| ⬅️ In | Terraform state (read-only) | Which resources are managed in code: local files or `s3://` (GetObject only), listed in `.simple-change/config.json` ([docs/config.md](docs/config.md)) |
| ➡️ Out | Unexplained changes page and API | `simple-change serve`: the page at `/unexplained`, the API under `/sec/change/` ([docs/openapi.json](docs/openapi.json)). Grouped by resource: what, who, how sure, when, why it is unexplained |
| ➡️ Out | JSON lines | `timeline attribute` (who, path, confidence, evidence, ClickOps and planned-in-code flags per event), `timeline export` (SimpleEvents predictions format) |
| ➡️ Out | `sec.change.v1` | Planned: attributed changes with confidence and ClickOps flag; not built yet |

<a id="scope"></a>
## 🎯 Scope

<table>
<tr><th>Does</th><th>Doesn't</th></tr>
<tr><td valign="top">

- ✅ Explains changes
- ✅ Says how sure it is
- ✅ Shows what it couldn't explain

</td><td valign="top">

- 🚫 Judge posture (SimpleCloudSecurity)
- 🚫 Decide alerts (SimpleDetect)

</td></tr>
</table>

<a id="roadmap"></a>
## 🗺️ Roadmap

- **M1 · Who changed what on day one**
- **M2 · Backbone carries real events**

**17 tasks** are tracked on the [Simplified Security Roadmap](#). The list below names them only; the status of each (todo, doing, done) is kept on the hub [task board](#), which is private for now.

<details>
<summary><b>All SimpleChange tasks</b></summary>

| | Task | Milestone | Size |
|---|---|---|---|
| [T020](#) | Read-only AWS onboarding role (CloudFormation + Terraform) | M1 | M |
| [T021](#) | Postgres schema: connected accounts, regions, ingest cursors | M1 | S |
| [T022](#) | CloudTrail LookupEvents backfill (90 days, newest first) | M1 | L |
| [T023](#) | Alternative: read CloudTrail from S3 org trail | M1 | M |
| [T024](#) | Normalizer: CloudTrail → OCSF API Activity (6003) envelope | M1 | M |
| [T025](#) | Change store with idempotent upsert | M1 | M |
| [T026](#) | Attribution rule: IAM Identity Center (SSO) session → person (high) | M1 | S |
| [T027](#) | Attribution rule: GitHub Actions OIDC → repo/ref (high) | M1 | M |
| [T028](#) | Terraform state index: resource ARN → module/address (planned in code) | M1 | L |
| [T029](#) | ClickOps flag | M1 | S |
| [T030](#) | Attribution engine: combine rules, confidence, unattributed | M1 | M |
| [T031](#) | API: unexplained changes | M1 | M |
| [T032](#) | Frontend: 'Unexplained changes' page | M1 | M |
| [T033](#) | Onboarding progress + time-to-first-insight metric | M1 | S |
| [T034](#) | E2E: fake AWS API → backfill → attribution → API | M1 | M |
| [T035](#) | Validate SSO and GitHub OIDC attribution on a real CloudTrail | M1 | S |
| [T043](#) | SimpleChange consumes sec.events.v1 | M2 | S |

</details>

<a id="timeline"></a>
## 🕰️ Entity change timeline (M1 code)

The first code implements the timeline of [ADR-0002](#) for AWS CloudTrail: rows store facts only, and lifetimes (incarnations), before values and the person behind an actor are derived when reading.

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

State lives in `.simple-change/timeline.jsonl`. An ingest holds an exclusive lock on `<state>.lock` while it reads, changes and rewrites the snapshot, so concurrent ingests into one state wait for each other instead of dropping rows. The new snapshot is synced to disk before it replaces the old one. Each run appends a telemetry line to `.simple-change/telemetry.jsonl`. References, generated by `go generate ./...`: [CLI](docs/cli.md), [config file](docs/config.md), [CloudTrail rule set](docs/aws-cloudtrail-rules.md), [telemetry fields](docs/telemetry.md).

**Managed in code.** List your Terraform states (local files or `s3://` backends, read-only) in `.simple-change/config.json` ([docs/config.md](docs/config.md)), and attribution says which changed resources are declared in Terraform, at what address. A console change to one of them is flagged as ClickOps on code. Without a config, managed in code stays `unknown`.

**Checks.** `make check` runs every CI gate (gofmt, vet, golangci-lint, `go test -race -cover`, generated docs up to date); the fixtures in `fixtures/cloudtrail` drive a golden end-to-end test. `make bench` compares ingest with telemetry on and off.

**Ground-truth harness.** `make harness SIMPLE_EVENTS_BIN=/path/to/simple-events` generates a fixed-seed corpus with every SimpleEvents change story, runs ingest and export (in file order and in reverse), scores the result with `simple-events score-timeline`, and fails on any wrong merge, wrong lifetime, wrong before value or missed row, and on any wrong, self-asserted or missing actor link. It needs a SimpleEvents build with `score-timeline` (v0.2.0 or later) and is skipped without one; a `SIMPLE_EVENTS_BIN` that does not run is an error. SimpleEvents writes no version into its truth, so the harness detects the format. The v0.2.0 truth has three known defects: it links an AWS actor to a person from an `AWSReservedSSO_` role and session name with no `userIdentity.onBehalfOf` in the record, names a lifetime whose create is not in the stream `pre-window` instead of `unknown-start:<first row>`, and gives a known before to two policy writes in one CloudTrail second. On that format the harness counts the differences those defects explain, requires the scorer's counts to equal them exactly, and gates everything else as usual; truth that already follows ADR-0002 v3 is gated in full. A truth field the harness does not know fails the run with a message that names it. `make harness-all` (`scripts/harness-all.sh`) builds the releases it must pass on from a SimpleEvents checkout (`SIMPLE_EVENTS_SRC`) and runs the harness on each, plus any built binaries in `SIMPLE_EVENTS_BINS`, with one PASS/FAIL line per build. Only AWS truth rows are scored in M1; other sources' rows are reported per story as not covered. Each run appends one line to `out/timeline-score.jsonl` (override with `TIMELINE_SCORE_OUT`).

**Real-log replay.** `scripts/replay-sandbox.sh` replays a saved real-AWS sandbox run (CloudTrail files from a lab account, plus the run's answer key and scorers) through this checkout, and fails when recall drops below the recorded value or any before or order flag is wrong. The real logs are never committed here: the script only points at them, through `SANDBOX_RAW` and `SANDBOX_DIR` (see the script header).

<a id="contributing"></a>
## 🤝 Contributing

- Read [AGENTS.md](AGENTS.md) first; the house rules apply to every file, commit and issue.
- Pick a task from the [roadmap board](#): assign yourself and move it to **In Progress**.
- Significant choices get an ADR in [`docs/adr/`](#).
- Synthetic fixtures only: `@example.com`, AWS account `111111111111`.

📐 [Design v1](#) · 📋 [Brief](#) · 🗂️ [Task board](#) (hub repo, private for now; to be published later)
