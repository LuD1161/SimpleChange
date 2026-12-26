# ADR-0016 (SimpleChange): keep a redacted copy of the CloudTrail record behind each change

## Status

proposed (2026-12-24). [ADR-0017](0017-record-summary-and-pointer.md) replaces what is
kept (a summary and a pointer by default, a full copy as an option) and how it
is stored; the redaction rules, keys and lifetimes here still apply.

## Context

A change on the Unexplained page says what happened ("CloudFormation updated
the role", "UpdateFunctionConfiguration") and why SimpleChange thinks so. To
check it, a reader wants the record CloudTrail actually logged. Until now a row
kept only `raw_ref`, the file and line the record was read from, and
`backfill` wrote `backfill#3`, which names no file at all. A reader had to
find the file and search it, and for a trail backfill had no way to tell
which S3 object held the record.

The record cannot simply be stored as read. Most secrets never reach
CloudTrail (it does not log a new access key's secret, and writes
`HIDDEN_DUE_TO_SECURITY_REASONS` in place of a login password), but values
whose content the caller chooses can: Lambda environment variables, EC2 user
data, a stack parameter named `DbPassword`, a field of a call SimpleChange has
no rule for. The timeline's rule is that no secret is ever stored
([docs/secret-hints.md](../secret-hints.md)), and a stored copy of the record
must keep that rule.

## Options

1. **Keep only a better pointer** (`s3://bucket/key#3`) and fetch the record
   on demand. The page would need read access to the trail bucket or the
   input files at serve time, fail once they are rotated or deleted, and
   still show the secrets they hold.
2. **Store the record as read, beside the row.** Shows secrets, against the
   timeline's rule.
3. **Store a redacted copy beside the rows of each change**, with a better
   pointer to where the full record was read.

## Decision

Option 3.

**What is kept.** One copy per event that has stored rows, keyed like a row
(org, source, account, event id), so reading a file twice stores it once. A
read, a dropped write (ADR-0012), a session-only record and a call on the
ignore list (ADR-0011) keep none: the store grows with changes, not with
traffic. A copy goes when its event's last row goes: a newer rule set that maps
the event to no rows, a dropped write that replaces its rows, and `db prune`
(the copy is deleted with the rows of its month). A re-read of the same record
from another file keeps the copy and the place it was first read; a different
copy (a newer rule set that redacts more) replaces it. An older rule set
never changes a copy, the same as rows.

**Redaction**, before the copy reaches the store, so the store never sees a
secret. The rules are rule-set config (`raw_record` in `aws_cloudtrail.json`),
not code:

- every field named in `secret_fields`, at any depth and in any letter case,
  is replaced by the same hint a row stores (length, edge characters for a
  long value, keyed `fp:` fingerprint), so `timeline find --fp` and the raw
  view agree;
- a field a call's rule marks `"secret": true`, and the call's
  `raw_record.event_fields` (SSM `PutParameter`'s `requestParameters.value`,
  an API Gateway key's `value`), are secret fields in that call's records;
- a field whose name contains a word in `redact_key_contains` (`password`,
  `passphrase`, `privateKey`, `secretKey`, `secretValue`, `clientSecret`,
  `apiKey`, `accessToken`, `refreshToken`, `authToken`) is a secret field;
- in an object that is a name/value pair (`pair_name_keys` such as
  `parameterKey`, `key`, `name`; `pair_value_keys` such as `parameterValue`,
  `value`), the value is a secret field when the name is one
  (`{"parameterKey":"DbPassword","parameterValue":…}`), whichever comes first;
- the `redact_fields` (`environment`, `userData`) become
  `{"simplechange_redacted":"value not stored"}` whatever they hold:
  credentials hide there under names that do not look secret;
- a secret field that holds an object or a list becomes that marker, never a
  hint (a hint of its JSON could show a nested secret's first characters);
  `null` and a source's own placeholder (`HIDDEN_DUE_TO_SECURITY_REASONS`)
  are kept, since they are not the secret;
- every other byte is kept as CloudTrail wrote it, keys in their order,
  except characters that are not printable (terminal escapes, bidirectional
  overrides), which are written as `\u` escapes so no terminal or page acts
  on them.

A field that holds a secret under a name none of these rules recognise, in a
call with no rule, would be kept. The word list and the pair rule are the
defence for that case; the tests plant secrets in each place listed above.

**Size.** A copy longer than `raw_record.max_bytes` (256 KiB, CloudTrail's
own record limit) after redaction keeps only its top-level fields of 2 KiB or
less and adds `simplechange_truncated` with the full size and the names of the
fields left out; the full record stays where `raw_ref` points.

**Where it was read.** `raw_ref` now names the source for every ingest path:
`file#L12` (JSONL), `file#3` (a JSON document), `s3://bucket/key#3` (the
record's position in a trail file; the trail reader now passes the object's
key to the store writer), `lookupevents:<account>/<region>/<class>#3` (a
LookupEvents page).

**Reading it.** `GET /sec/change/events/{id}/raw` (OpenAPI `RawRecords`),
the page `/events/{id}/raw`, linked as "View raw CloudTrail record" from every
change on the Unexplained and `/changes` pages, and
`simple-change timeline raw --event <id> [--json]`. Each is scoped to the
caller's org: another org's event is the same 404 as an unknown id.

**Storage.** Postgres table `sc_raw_records` (migration `20261225000000`):
primary key `(org_id, source, source_tenant, source_event_id)`, indexes
`(org_id, source_event_id)` for the view and `(org_id, occurred_at)` for
prune, the record as `text` so its bytes are served as stored. Not
partitioned: `db prune` deletes by time, as for dropped writes. The runtime
role gets DML on it like every `sc_` table. The JSONL state file gains `raw`
lines, loaded after the rows; a line whose event has no rows is not kept.
Older binaries refuse a state file with `raw` lines (they refuse unknown
line kinds), so a downgrade needs the state rebuilt from the input.

## Measurements

Inputs: 72,060 synthetic records (SimpleEvents `0.3.2-0.20261219201349-e0b61ee5ed76`:
`generate -n 50000 --sources aws=1 --seed 9`, `generate -n 20000 --sources
aws=1 --scenarios all --seed 11`, and `testdata/corpus/aws-2000.jsonl.gz`),
base commit `aa8e5ee`, go1.27.4, linux/amd64, AMD Ryzen 7 8845HS. They made 768
changes; none of these synthetic records needed redaction or truncation.

| | per change | per 1,000 changes |
|---|---|---|
| redacted record (mean; p50 1,832 B, p99 2,463 B, max 2,768 B) | 1,745 B | 1.7 MB |
| JSONL state, `raw` lines | 1,996 B | 2.0 MB |
| Postgres `sc_raw_records`, heap + indexes after `VACUUM` (1,613,824 B for 768) | 2,101 B | 2.1 MB |
| worst case (every record at the cap) | 256 KiB | 256 MiB |

For scale, the 768 timeline rows of the same run take 1,204,224 B in
Postgres: the copies roughly double the store per change. The 50,043-record
file alone grew the JSONL state from 1,191,400 B to 1,610,715 B (222 changes).

Ingest throughput: `BenchmarkIngest` (aws-2000 corpus, where 147 of 2,004
records are changes and keep a copy), base and this change compiled once each
and run alternately, 5 rounds of `-benchtime 3s -count 2`, on a machine with
other work running (load average about 7). Telemetry off: minimum 16.18 ms/op
base, 16.46 ms/op with copies (+1.7%); median 16.56 and 17.59 (+6%). Telemetry
on: minimum 15.44 and 16.79; median 18.46 and 18.11. Allocated bytes per run
4.13 MB and 4.58 MB (+11%: the 147 copies). In a CPU profile of the same
benchmark the redactor (`rules.Set.RawRecord`) is 3.4% of ingest CPU. So the
copies cost a few percent of ingest time, in proportion to how many records
are changes; reads and ignored traffic cost nothing. The redactor is a single
pass over the record's bytes with a bounded cache of field-name decisions (a
version that re-parsed each object with `encoding/json` doubled ingest time).
End to end, ingesting the 50,043-record file (222 changes) took 470–494 ms on
the base and 472–489 ms with copies (three alternating runs each, warm cache,
`--telemetry off`).

New telemetry: `ingest.raw_records_kept`, `raw_records_truncated`,
`raw_record_bytes`, `raw_records_failed` (a record that could not be
redacted keeps no copy; its rows are still stored), and
`prune.raw_records_removed`.

## Consequences

- A reader can check any change against what CloudTrail logged, and see which
  file or object holds the full record.
- The store roughly doubles per change (2 KB). It does not grow with reads,
  failed calls or ignored traffic, and retention removes copies with their
  rows.
- Changes ingested before this version have no copy until their input is read
  again; the raw view says so.
- The redaction rules are a second place that must know where secrets live.
  A newly known secret-bearing field needs a rule-set change (a
  `secret_fields` entry, an `event_fields` entry or a word), which bumps the
  rule-set version, and the next re-read replaces the stored copies.

## Addendum: one redaction for copies and rows, values found by shape

Rule set version 16 widens the redaction and makes it the only one:

- **Rows use it too.** A change's value read from the record (a tag set, for
  example) goes through the same redactor as the copy before it is stored, so
  a name/value pair whose name is secret (a tag key `db_password`) is hinted
  in the row as it already was in the copy. A change whose filled path ends in
  a secret-looking name stores a hint, except a `true` or `false` value.
- **Names are compared loosely:** any letter case, `_` and `-` ignored, so
  `client_secret` matches the word `clientSecret`.
- **`environmentVariables`** joins the `redact_fields`, and an `event_fields`
  entry may say `"replace": true` to store the marker whatever the field
  holds: Step Functions `StartExecution`/`StartSyncExecution` `input` and SSM
  `SendCommand` `parameters`.
- **A string that holds JSON** is parsed and redacted inside, up to 4 levels.
- **A value scan** replaces, in any string, the part that is shaped like a
  secret: `NAME=value` with a secret-like NAME, a password in a URL, a PEM
  private key block, GitHub, Slack, Stripe live and Google API tokens, and
  JSON Web Tokens. A one-pass check for the patterns' markers keeps the scan
  off most strings. New telemetry: `ingest.raw_values_scrubbed`.

A newly known secret-bearing field still needs a rule-set change, but free
text and generic maps no longer depend on a field name being listed.
