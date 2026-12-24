# ADR-0010 (SimpleChange): backfill reads a trail's S3 log files when it can, else LookupEvents

## Status

proposed (2026-12-22).

## Context

`backfill` walks CloudTrail `LookupEvents`, which has three limits:

- **Speed.** About 2 calls per second per region, 50 events a call: at most
  about 100 events per second per region, however fast the reader is.
- **Scope.** Management events of one account only, 90 days at most. No data
  events, and no other account of the organization.
- **Filtering.** One lookup attribute per call. That is why backfill runs one
  stream for management writes and one per session-issuing STS call.

Most accounts that care about change history already have a trail that delivers
log files to S3, often an organization trail covering every member account. The
onboarding role ([deploy/onboarding](../../deploy/onboarding/README.md)) already
grants `cloudtrail:DescribeTrails` and, when the user passes `TrailBucketArn`,
`s3:ListBucket` and `s3:GetObject` on that bucket (and `kms:Decrypt` through S3
with `TrailKmsKeyArn`). Until now nothing used them.

The file-ingest path (`timeline ingest --in AWSLogs/`) already reads the same
`.json.gz` files from disk, so parsing them is solved. What was missing is
finding the trail, listing and reading its files from S3, and a resumable
position.

## Options

1. **LookupEvents only.** Simple, but slow and blind to data events and member
   accounts.
2. **S3 only, given by the user.** Fast, but a user without a trail, or whose
   role cannot read the bucket, gets nothing.
3. **Choose automatically, with a fallback.** Ask CloudTrail for trails, probe
   the bucket, read it if usable, else walk LookupEvents. Flags force either.

## Decision

Option 3. `--source auto` (the default):

- **Find the trail:** `DescribeTrails` with shadow trails included, one call in
  us-east-1, so trails homed in any region and the organization's trail are
  seen. Of the trails that deliver to S3, take an organization trail first,
  then a multi-region trail, then the lowest ARN, so the choice is stable.
  `--trail-bucket` and `--trail-prefix` skip discovery.
- **Probe:** list the trail's directories and read the newest log file inside
  the window, which must decode as a CloudTrail log file. Files that do not
  are passed over, up to 5; a bucket holding only such files counts as having
  no log files. The bucket's region is the trail's home region (or
  `--trail-region`). If S3 answers with a redirect, the region it names in
  `x-amz-bucket-region` is tried once. This needs no `s3:GetBucketLocation`,
  which the role does not have.
- **Fall back:** no trail, discovery denied, bucket not readable, or no file in
  the window all mean LookupEvents. The reason goes to stderr and to telemetry
  (`fallback_reason`). `--source trail` turns each of these into an error;
  `--source lookup` skips the trail entirely.

**Reading.** CloudTrail's key layout is fixed:
`<prefix>/AWSLogs/[<o-org-id>/]<account>/CloudTrail/<region>/YYYY/MM/DD/<account>_CloudTrail_<region>_<YYYYMMDDTHHmmZ>_<random>.json.gz`.
The reader lists account and region directories with a `/` delimiter, then
walks each (account, region) day by day from today back `--days` UTC days,
each day's files newest key first. Within one account and region the keys sort
by delivery time, so key order is the read order. Streams run 8 at a time;
S3 has no per-region cap like LookupEvents, so there is no rate limiter, and
the S3 client keeps the SDK's retryer.

**Position.** Each (account, region) is one stream with scope
`<account>/<region>/trail`, distinct from the LookupEvents scopes so the two
sources never read each other's position. In store mode
([ADR-0008](0008-backfill-store-mode-cursor.md)) each file's records and the
stream's position commit in one transaction. The position is a range of keys:
`Low`, the oldest file the backward walk committed, and `High`, the newest file
committed, with `Done` once the backward walk reached the window start. A rerun
first reads the files above `High`, oldest first, each advancing `High`: those
CloudTrail delivered after the last run, late files for a day already read
included. Then, unless `Done`, it continues the backward walk below `Low`.
A file's key carries the minute CloudTrail named it, which can be a few minutes
before the file lands, so a file can appear just below `High` after `High` was
saved, even during the scan that saved it. Each rerun therefore also reads
again the files named within the rescan window below `High` (and not below
`Low`): one hour by default, set with `--trail-rescan`. The
store replaces an event's rows by event id, so rereading a committed file
changes nothing; the cost is about an hour of files per stream per rerun
(`objects_overlap_reread`). A file landing later than the window after the
time in its name is still missed; CloudTrail delivers within minutes on
average, but does not guarantee it. The default is an hour rather than a day
because the cost scales with the organization: an organization trail of 50
accounts in 17 regions has about 850 streams, so a 24-hour window rereads about
245,000 files per run, an hour about 10,000. `backfill` says on stderr, in store
mode, how far it rereads and how to change it; users who need late deliveries
caught raise the window.

## Consequences

- **More records in pipe mode.** A trail file holds every event the trail logs,
  read-only and data events included, where the LookupEvents streams fetch only
  management writes and session-issuing STS calls. `timeline ingest` keeps only
  changes and sessions, as it does for files from disk, so the timeline is the
  same. The JSONL in between is larger.
- **Whole days.** The window is whole UTC days of delivery time. A file
  delivered just after midnight can hold events from the day before, and the
  first day read can hold events older than `--days`. Coverage is claimed from
  the records' own event times, as for file ingest.
- **Every account and region.** A trail read covers every account and region
  the trail holds; `--region` applies to LookupEvents only. `--account` still
  names the account whose role is assumed.
- **Reruns pick up new files.** Unlike the LookupEvents streams, which continue
  only backward, a store-mode rerun of a trail stream also reads every file
  delivered since the last run (`objects_since_last_run`). Pipe mode keeps no
  position and reads the window again.
- **Failures.** A file that is not a CloudTrail log file is counted
  (`objects_malformed`) and skipped. A file that decompresses past 64 MiB, or
  a read error after the probe (an object under a different KMS key, a
  download cut off, a throttle the SDK's retries could not absorb) fails the
  run rather than being skipped, since skipping would lose its records without
  a trace; in store mode the saved positions let a rerun resume.
- **Memory.** Each file is decompressed as it downloads, so a worker holds one
  decompressed file (at most 64 MiB) and its records, never the compressed
  copy as well. With 8 workers the worst case is about 1 GiB, for files far
  larger than CloudTrail delivers.
- **Telemetry.** The backfill summary says `source` (`trail` or `lookup`), the
  chosen `trail`, `trail_region`, and for trail reads `streams`, `list_calls`,
  `objects_read`, `object_bytes`, `objects_malformed`,
  `objects_resume_skipped`, `objects_since_last_run`, `objects_overlap_reread` and `trail_seconds`, beside the existing `pages`
  (files), `events` (records) and per-region counters. All are in-memory
  atomics, a few per file, written once at the end. As for the LookupEvents
  reader, the counters cannot be switched off, so there is no on/off
  benchmark; a few atomic adds per file sit beside an S3 GET and a gunzip.
- **Not yet measured.** How much faster a trail read is than LookupEvents on
  a real account. The real-sandbox run will record it; until then the only
  claim is that the trail read is not bound by LookupEvents' rate limit.

## Addendum: reading some accounts and regions

Reading "every account and region" of an organization trail costs more than
it needs to: to backfill one account, `backfill` listed and downloaded every
member account's files, because `--account` names only the account whose role
is assumed.

- **Options.** (a) Read everything and drop other accounts' records after
  download. (b) Filter while the streams are found, before any file is
  listed. (c) Default the filter to `--account`.
- **Decision: (b), opt-in.** `--trail-accounts` and `--trail-regions` limit
  the streams. The account filter applies before an account's region
  directories are listed, so an excluded account costs only its entry in the
  listing of `AWSLogs/` (or of the organization's directory). The region
  filter applies to the region directories of the selected accounts, before
  any file of an excluded region is listed or downloaded. The probe uses the
  same streams, so it never reads an excluded stream's file. Option (a)
  would still pay for every download; (c) would change what an existing
  command reads, and the role's account is often not the one wanted (the
  management account reading a member's logs).
- **Scope first.** After the probe and before the run, `backfill` prints the
  planned scope on stderr: accounts found and selected, the regions found in
  the selected accounts and those selected (an excluded account's regions
  are never listed, so they are not counted), and the streams to read and
  left out. A filter entry the bucket has no directory for is a warning, not
  an error, since an account can simply have no files yet.
- **No silent widening.** A filter that selects no stream fails the run, and
  so does a run that would fall back to LookupEvents with a filter set:
  LookupEvents reads another scope than the one the filters ask for.
- **Store mode.** Read positions are per (account, region), so an excluded
  stream's position is neither read nor written; a later run without the
  filter continues it where it stood.
- **Telemetry.** `streams_selected` (equal to `streams`), `streams_excluded`
  (streams of the selected accounts left out by the region filter),
  `accounts_excluded`, and `trail_accounts` and `trail_regions` when set.
