# ADR-0017 (SimpleChange): keep a summary and a pointer, not a copy, of each change's CloudTrail record

## Status

proposed (2026-12-26). Replaces the "what is kept" and "storage" parts of
[ADR-0016](0016-raw-cloudtrail-record-per-change.md); its redaction rules,
keys and lifetimes stay.

## Context

ADR-0016 kept a full redacted copy of the record behind each change. The
copies are the largest part of the database: 2,628 of about 4,000 bytes per
change on SQLite. Nearly all of each copy repeats what the timeline row
already holds, and the full record usually still exists in the log file it was
read from, which `raw_ref` names.

What a reader wants without opening anything is small: where the call came
from (source IP), what sent it (user agent) and what it asked for (the
request).

## Options

1. **Keep full copies, compressed.** Needs no log file later. Still stores
   every record a second time.
2. **Keep only the pointer.** Smallest, but a deleted log file loses the
   source IP and the request as well.
3. **Keep a short summary and the pointer; read the full record from the log
   file when someone opens it.** Full copies stay available as an option.

## Decision

Option 3, with option 1 as the `copy` mode.

**Modes.** `--raw pointer|copy` on `timeline ingest` and store-mode
`backfill`, or `raw_records.mode` in the config file. The default is
`pointer`. `copy` is for piped input, offline use, and logs that are deleted
early.

**The summary** is `sourceIPAddress`, `userAgent` and `requestParameters`
under CloudTrail's own names, at most 1 KiB, redacted by the same function as
a full copy. Request fields that do not fit are left out and named in
`simplechange_left_out`; short fields are kept even when a long one before
them is not. The change pages, `GET /sec/change/events/{id}` and
`timeline show --verbose` show it directly.

**The pointer** is the record's `raw_ref`, with a local path made absolute so
it works from any folder. `--logs-at DIR=s3://bucket/prefix` says that a local
folder is a copy of an S3 prefix; records read from it point at S3.

**Opening the full record.** The raw view (`/events/{id}/raw`, its API and
`timeline raw`) reads the log file, finds the record by event id and account,
redacts it with the rules of the running version, and shows it. Nothing read
this way is stored. S3 objects are read with the AWS SDK default credential
chain and `GetObject` only. A read is limited to 20 seconds.

When it cannot be read, the page still answers 200 with the summary and one
sentence that says why: the record came from no file (piped input,
LookupEvents), the file is gone, access was refused, or the file no longer
holds the event. S3 answers "forbidden" for a missing object when the caller
may not list the bucket, so "no permission" can also mean "deleted".

**Input with no file.** At the end of an ingest from a pipe or LookupEvents in
pointer mode, SimpleChange says how many records have no log file to open and
names `--raw copy`.

**Compression.** Both database stores compress what they keep with DEFLATE
from the Go standard library, primed with a dictionary of the text CloudTrail
records share (`internal/store/rawdict_v1.txt`); without it, a single short
record barely compresses. The first byte names the format. The dictionary is
part of the stored format and never changes; a test pins its hash. The JSONL
state stays readable text.

**Reading an event again** replaces what is kept with the current mode's
form, in both directions, so new redaction rules always reach stored records.
A summary's pointer follows its log file: reading the event from a new place
updates it, and reading it from a pipe keeps the place already known.

## Measurements

72,060 synthetic records (SimpleEvents `0.3.2-0.20261219201349-e0b61ee5ed76`:
`generate -n 50000 --sources aws=1 --seed 9`, `generate -n 20000 --sources
aws=1 --scenarios all --seed 11`, and `testdata/corpus/aws-2000.jsonl.gz`),
773 changes, SQLite after `VACUUM`, base commit `5b082db` (v0.3.0),
go1.27.4, linux/amd64, AMD Ryzen 7 8845HS.

| | v0.3.0 | `pointer` | `copy` |
|---|---|---|---|
| kept record, mean | 1,734 B | 130 B | 453 B |
| `sc_raw_records` with its indexes, per change | 2,628 B | 482 B | 832 B |
| whole database | 3,473,408 B | 1,810,432 B | 2,080,768 B |

`timeline attribute` and `timeline export` give byte-identical output for all
three. Ingest of the same files, alternating runs with other work on the
machine: 732 to 927 ms before, 798 to 1,014 ms with `pointer`.

New telemetry: `ingest.raw_summaries`, `ingest.raw_no_pointer`, and
`raw_reads.*` (full records read back, by outcome).

## Consequences

- The full record is only as durable as the log file. Deleting or expiring
  logs loses everything except the row and the summary.
- `serve` and `timeline raw` need read access to the log files: the local
  path, or `s3:GetObject` on the trail bucket. Without it they show the
  summary and say so.
- Records kept by an earlier version stay full copies until their event is
  read again. To keep them full, set `raw_records.mode` to `copy` before the
  next run.
- Compressed records cannot be searched with SQL or `grep`. A check for
  leaked secrets must read them through the store.
- Older binaries refuse a database with this schema, as with any migration.
