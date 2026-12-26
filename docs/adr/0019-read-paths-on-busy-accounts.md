# ADR-0019 (SimpleChange): read paths that hold up on busy accounts

## Status

proposed (2026-12-26).

## Context

A busy account stores hundreds of thousands of changes a day. On a
synthetic 24-hour write-heavy account (3.2 million calls, 383,359 stored
changes, default SQLite store) every read path held the whole timeline or
paid one store query per change:

- `timeline attribute`: 1.66 GB peak, 23.9 s.
- `timeline export`: 1.80 GB peak.
- `serve`: the first Unexplained API request took 27.6 s (the index is
  built on the first request for each store generation), and the
  Unexplained page 30.2 s; 2.23 GB peak.

## Decision

1. **Read in event order, a page at a time.** The store gets `EventRows`:
   every row of an org in event order, a page of whole events at a time,
   with no cursor held between pages. `timeline attribute` writes each event
   as it is attributed; the Unexplained index reads the store in one walk
   instead of one query per subject.
2. **One session read per access key.** The store-backed attribution
   engine reads every session that issued a key once and cuts each call's
   window from that list, instead of one query per call.
3. **Export keeps lines, not entities.** Entities are read one at a time
   and only each row's encoded line is kept until the final sort.
4. **SQLite raw records read off the event index** (`INDEXED BY`). Without
   table statistics SQLite served the query's ORDER BY from the primary key
   and scanned every record of the org on each call: 24 ms a call at
   380,000 records, once per change on the page.
5. **serve builds the index ahead of requests**, with the web UI's index
   derived from it (`/api/v2`), at start and whenever the store moves to a
   new generation, so a request finds it ready. A request
   that comes during a build waits for it, then reads the store's
   generation again: it is never answered from a generation older than the
   one current when its turn came.
6. **Shared strings in the index.** Repeated strings (accounts, actors,
   attribution fields, sentence fragments) are stored once.

## Options not taken

- **Persist the Unexplained index at ingest.** Attribution depends on data
  that may arrive after the change (an AssumeRole record read later in a
  backfill) and on serve's own options (Terraform state, owners, minimum
  confidence). An index computed at ingest would show stale or wrong
  attributions without saying so. Building ahead in serve gives the same
  first-request latency once serve has run for one build time, and stays
  correct.
- **Serve the previous generation while rebuilding.** Faster under
  continuous ingest, but the page would show counts that no longer match
  the store, with nothing on the page saying so.

## Consequences

Measured on the synthetic input above, on the same machine and store, with
the binary before and after this change (`run.sh` in the measurement
notes ingests the input, then times each step and reads its peak resident
memory):

| Step | Before | After |
|---|---|---|
| `timeline attribute` | 1.66 GB, 23.9 s | 142 MB, 12.7 s |
| `timeline export` | 1.80 GB | 1.31 GB |
| Unexplained API, first request right after start | 27.6 s | 10.8 s; 0.02 s once the ahead build has finished |
| Unexplained page | 30.2 s | 0.09 s |
| `serve` peak | 2.23 GB | 1.78 GB |

The machine was shared and loaded (load average around 50 on 16 CPUs), so
times vary by a few seconds between runs; memory does not.

Outputs (`attr.jsonl`, `preds.jsonl`, the API and the page) are the same
bytes before and after, apart from the clock.

Limits: export memory is now bounded by the largest single entity (here one
no-rule subject with 154,000 rows); serve still holds every change in memory,
about 1.8 KB each. A compact change record is the next step for both.
