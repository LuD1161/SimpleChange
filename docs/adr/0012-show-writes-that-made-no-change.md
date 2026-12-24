# ADR-0012 (SimpleChange): show writes that made no change beside the Unexplained headline

## Status

proposed (2026-12-24).

## Context

The Unexplained page and its API compute the unexplained share from stored
changes only. A write record that produced no row was counted in the ingest
summary and telemetry, and nowhere a reader of the page would look: a console
change made by a person could be missing from the page, and nothing on the
page said so.

ADR-0011 keeps most such writes as `no_rule` rows. What still produces no row:

- **failed calls** with no rule, and failed calls whose rule names the
  resource only in the response (a failed create): they changed nothing;
- **records without a `readOnly` flag** (older CloudTrail records) for a call
  with no rule: not presumed to be writes;
- **AWS service events** with no rule: AWS acted, not a caller;
- **successful writes no row could be built from**: a rule's condition left
  the record out (S3 Control `TagResource` on something other than a bucket)
  or a field it reads was missing, and no no-rule row could take its place;
- **calls with no rule when the rule set keeps no `no_rule` rows** (a custom
  rule set);
- **data events** (object reads and writes, function invokes) and calls on
  the **reviewed ignore list** (ADR-0011).

## Options

1. **Show the ingest run's counters on the page.** They are per run, not per
   organization, are lost between runs, and count a file read twice twice.
2. **Store per-call counts** per account and day. A file read twice, or a
   backfill that overlaps a live run, counts twice, and a newer rule set that
   classifies a call cannot take it back out.
3. **Store one record per dropped event**, keyed like a timeline row, with
   the call name, reason and time. A re-read stores it once; a batch that
   writes rows for the event removes it, so a newer rule set clears it; the
   same "older rule set never undoes a newer one" check as rows applies.

## Decision

Option 3, for every reason above except data events and ignored calls.

- `store.EventBatch.Dropped` carries the record; both backends keep one per
  event (the JSONL state file as `dropped` lines, Postgres as
  `sc_dropped_writes`), and `Store.DroppedWrites` adds them up: the total,
  counts by reason, and the top calls.
- The page shows, beside the headline: how many writes made no change, by
  reason in plain words, the ten most frequent call names, how many of the
  counted changes have no detailed rule, and, in a note, what is never counted
  (data events, and each call on the ignore list by name). It says the
  numbers cover the whole organization and that the list filters do not
  change them. The API returns the same as `progress.not_stored` and
  `counts.no_rule`.
- Data events are left out: they were never changes, they can outnumber
  management events by orders of magnitude, and one stored record each would
  make the store grow with traffic. The page names them as not counted.
- Ignored calls are left out for the same reason: they are reviewed noise
  arriving every few minutes per instance. The ingest summary still counts
  them (`ingest.events_ignored`).
- Retention deletes dropped writes older than the window start, as it drops
  rows.

## Consequences

- No write that reached the normalizer is missing from the page without the
  page saying so: it is a change, a counted write that made none, or in a
  named category the page says it does not count.
- One small record per dropped event. Failed calls are the bulk of it; an
  account with a retry loop on a denied call adds a record per attempt.
- A JSONL state file written by this version has `dropped` lines, which an
  older binary refuses to load.
- The page's numbers do not follow the list filters (account, dates,
  resource). The page says so; scoping them is a later change if it is
  wanted.
