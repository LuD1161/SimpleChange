package telemetry

import (
	"math/bits"
	"runtime/metrics"
	"sync/atomic"
	"time"
)

// Store holds the timeline store counters every backend reports the same
// way, because they are measured outside the backend: how many write
// batches ingest sent and the rows they carried, how long each took, and
// how many entity reads were made and how long they took. Counters only one
// backend has (Postgres transaction retries) live with that backend. Each
// call is a few atomic adds and no I/O; the summary is written once, at
// exit.
//
// All methods accept a nil receiver and then do nothing.
type Store struct {
	Batches   atomic.Uint64 // ReplaceEvents calls
	BatchRows atomic.Uint64 // rows those batches carried

	batchSumUS  atomic.Uint64
	batchLat    [latBuckets]atomic.Uint64
	EntityReads atomic.Uint64 // EntityRows calls
	readSumUS   atomic.Uint64
	readLat     [latBuckets]atomic.Uint64
	// GCPercent is the garbage collector target the command ran with when
	// it set one (ingest on a database: cli.ingestGCPercent), 0 when it
	// left the Go default or the GOGC variable in charge.
	GCPercent atomic.Int64
	gcBase    atomic.Uint64 // collections completed before SetGCPercent
}

// SetGCPercent records the collector target a command set, and the
// collections completed so far, so gc_cycles counts only the run's own.
func (s *Store) SetGCPercent(p int) {
	if s == nil {
		return
	}
	s.gcBase.Store(gcCycles())
	s.GCPercent.Store(int64(p))
}

func latBucket(d time.Duration) (uint64, int) {
	us := uint64(0)
	if d > 0 {
		us = uint64(d / time.Microsecond)
	}
	return us, min(bits.Len64(us), latBuckets-1)
}

// Batch counts one ReplaceEvents call of rows rows that took d, commit
// included.
func (s *Store) Batch(rows int, d time.Duration) {
	if s == nil {
		return
	}
	s.Batches.Add(1)
	s.BatchRows.Add(uint64(rows))
	us, b := latBucket(d)
	s.batchSumUS.Add(us)
	s.batchLat[b].Add(1)
}

// EntityRead counts one EntityRows call that took d.
func (s *Store) EntityRead(d time.Duration) {
	if s == nil {
		return
	}
	s.EntityReads.Add(1)
	us, b := latBucket(d)
	s.readSumUS.Add(us)
	s.readLat[b].Add(1)
}

// Snapshot returns the summary's "store" object; nil for a nil receiver.
func (s *Store) Snapshot() map[string]any {
	if s == nil {
		return nil
	}
	hist := func(h *[latBuckets]atomic.Uint64) map[string]uint64 {
		out := map[string]uint64{}
		for i := range h {
			if v := h[i].Load(); v > 0 {
				out[latLabel(i)] = v
			}
		}
		return out
	}
	out := map[string]any{
		"batches": s.Batches.Load(), "batch_rows": s.BatchRows.Load(),
		"batch_latency_us_sum": s.batchSumUS.Load(), "batch_latency_us_histogram": hist(&s.batchLat),
		"entity_reads": s.EntityReads.Load(), "entity_read_latency_us_sum": s.readSumUS.Load(),
		"entity_read_latency_us_histogram": hist(&s.readLat),
	}
	if p := s.GCPercent.Load(); p != 0 {
		out["gc_percent"] = p
		out["gc_cycles"] = gcCycles() - s.gcBase.Load()
	}
	return out
}

// gcCycles is the number of completed garbage collections so far. Read once,
// when the summary is written.
func gcCycles() uint64 {
	sample := []metrics.Sample{{Name: "/gc/cycles/total:gc-cycles"}}
	metrics.Read(sample)
	if sample[0].Value.Kind() != metrics.KindUint64 {
		return 0
	}
	return sample[0].Value.Uint64()
}

// StoreFields documents the store counters, for docs/telemetry.md.
func StoreFields() [][2]string {
	return [][2]string{
		{"store.batches", "Write batches (ReplaceEvents calls) ingest made; each is one transaction on postgres."},
		{"store.batch_rows", "Rows those batches carried."},
		{"store.batch_latency_us_histogram.<le>", "Batches by time to apply and commit, in the power-of-two microsecond buckets serve uses (lt_1, lt_2, ... ge_67108864)."},
		{"store.batch_latency_us_sum", "Total batch time in microseconds."},
		{"store.entity_reads", "EntityRows calls (one entity's rows)."},
		{"store.gc_percent", "Garbage collector target (GOGC) the ingest ran with, when it set one: a database-backed ingest keeps a small heap, so it collects less often than the Go default unless GOGC is set. Absent otherwise."},
		{"store.gc_cycles", "Garbage collections completed from the moment the command set store.gc_percent until the summary was written."},
		{"store.entity_read_latency_us_histogram.<le>", "EntityRows calls by latency, power-of-two microsecond buckets."},
		{"store.entity_read_latency_us_sum", "Total EntityRows time in microseconds."},
		{"store.session_prune.before", "Ingest and store-mode backfill: the org's STS sessions before the end-of-run prune (docs/adr/0015-prune-unused-sessions.md). 0 when the prune was skipped (the skipped_ counters), since a skipped prune counts nothing."},
		{"store.session_prune.pruned", "Sessions the prune deleted: none of the rules below kept them."},
		{"store.session_prune.kept", "Sessions left after the prune."},
		{"store.session_prune.kept_recent", "Kept because they expired less than the grace window before the newest event in the store, so a change still to come can find them."},
		{"store.session_prune.kept_referenced", "Kept because a stored change was signed with their access key or names their session ARN."},
		{"store.session_prune.kept_sso", "IAM Identity Center sign-ins kept because a stored change's session joins to them."},
		{"store.session_prune.kept_chain", "Kept because they issued a kept session, directly or further up the role chain."},
		{"store.session_prune.kept_roles", "Kept as the newest session of a role and identity provider no other kept session names, so the roles attribution lists (CI roles) stay the same."},
		{"store.session_prune.grace_seconds", "The grace window, from `--session-grace` or `retention.session_grace`."},
		{"store.session_prune.duration_us", "Time the prune took, in microseconds."},
		{"store.session_prune.skipped_nothing_expired", "1 when the prune returned after its first check: no session was issued and expired more than the grace before the newest event, so none could be deleted. 0 otherwise."},
		{"store.session_prune.skipped_too_soon", "1 when the prune skipped its full pass because the org gained fewer than a quarter as many sessions as the last full pass kept; the sessions it would delete wait for a later run. 0 otherwise."},
		{"store.session_prune.skipped_few_expired", "1 when the prune skipped its full pass because fewer of the org's sessions could be deleted than `retention.session_prune_min_expired` asks for (default a tenth); the sessions it would delete wait for a later run. 0 otherwise."},
		{"store.session_prune.expired_estimate", "When that share was checked: the sessions issued more than the grace before the newest event, less the old sessions the last full pass kept, counted on the issue-time index without reading a session."},
		{"store.session_prune.consecutive_interrupted", "When interrupted: how many full passes in a row (this one included) another writer has stopped before they finished, each repeating the reads (SQLite and Postgres keep the count in `sc_session_prune`; a finished pass sets it to 0). A count that keeps growing means a concurrent writer is starving the cleanup."},
		{"store.session_prune.read_us", "Time the full pass spent reading to plan the deletes, outside any write transaction, in microseconds (SQLite and Postgres; 0 when skipped or on the JSONL store)."},
		{"store.session_prune.delete_us", "Time the full pass spent removing sessions (its delete transactions, or the copy-and-swap transaction on SQLite), in microseconds."},
		{"store.session_prune.delete_batches", "Delete transactions the full pass committed (at most 20,000 sessions each on SQLite, 2,000 on Postgres), or 1 for a SQLite copy-and-swap; another writer waits for one of them at most."},
		{"store.session_prune.path", "SQLite only: how the full pass removed sessions: `delete` (batched delete transactions) or `swap` (copied every row left, of every org, into a new table and swapped it in). The swap is chosen when the sessions removed (`pruned`) are at least 1,000 and at least half of `path_retained`, that is at least a third of the rows the table held. Empty when skipped, a dry run, or on Postgres."},
		{"store.session_prune.path_retained", "SQLite only: the rows left in the sessions table that `path` was chosen on: every org's sessions that stay when the table was counted, or the org's own kept sessions when those alone ruled the swap out. 0 when skipped, a dry run, or on Postgres."},
		{"store.session_prune.read_changes_us", "Part of read_us: reading the distinct session references of every stored change."},
		{"store.session_prune.read_recent_us", "Part of read_us: reading the recent sessions' roles and callers."},
		{"store.session_prune.read_candidates_us", "Part of read_us: reading the old sessions the plan could keep (candidates), following callers up role chains."},
		{"store.session_prune.candidates", "Old sessions the full pass read to plan (reachable from a stored change or a recent session, or the newest of their role); every other old session is deleted without being read."},
		{"store.session_prune.interrupted", "1 when another writer changed the store while the prune deleted, so it stopped early; pruned counts what it deleted. 0 otherwise."},
		{"store.merge.sources", "Number of SQLite source stores passed to `db merge`."},
		{"store.merge.batch_size", "`--batch-size`: rows and sessions read per page, and dropped writes per write transaction. Timeline rows, raw records and sessions are each written in one transaction per source."},
		{"store.merge.events", "Events visited in the sources."},
		{"store.merge.rows", "Timeline rows visited in the sources."},
		{"store.merge.sessions", "Source sessions written: those selected by the combined stored-change reference graph, the web-identity role/provider fallback, and the recent rule."},
		{"store.merge.sessions_recent", "Of `sessions`, those the recent rule selected: they had not expired `grace_seconds` before their part's newest event, so a change in a part merged later can still use them (ADR-0023). Some are also referenced by a stored change."},
		{"store.merge.grace_seconds", "Session grace the recent rule used: `--session-grace`, else `retention.session_grace` (default 24h)."},
		{"store.merge.dropped_writes", "Dropped writes visited in the sources."},
		{"store.merge.raw_records", "Raw records visited in the sources."},
		{"store.merge.coverage_intervals", "Coverage intervals visited in the sources."},
		{"store.merge.row_copy_us", "Part of duration_us: copying timeline rows, raw records, dropped writes and coverage from every source."},
		{"store.merge.session_select_us", "Part of duration_us: choosing the sessions to keep (reference graph, web-identity fallback, recent rule) across the destination and every source."},
		{"store.merge.session_copy_us", "Part of duration_us: writing the chosen sessions into the destination."},
		{"store.merge.duration_us", "Total command duration in microseconds."},
	}
}

// PruneFields documents the counters of `db prune`, for docs/telemetry.md.
func PruneFields() [][2]string {
	return [][2]string{
		{"prune.applied", "1 when the run dropped (`--yes`), 0 for a dry run, which only counts."},
		{"prune.retention_months", "The retention window in months (`retention.months` or `--months`); 0 means retention is off and nothing was read."},
		{"prune.window_start_unix", "Start of the window, Unix seconds: rows before it are dropped, sessions from one month earlier."},
		{"prune.row_partitions", "Months of timeline rows dropped (or, on a dry run, that would be)."},
		{"prune.session_partitions", "Months of STS sessions dropped (or that would be)."},
		{"prune.rows_removed", "Timeline rows those months held."},
		{"prune.sessions_removed", "Sessions those months held."},
		{"prune.raw_records_removed", "Redacted CloudTrail records kept beside rows (the raw view) whose events occurred before the window start: they go with their rows."},
		{"prune.dropped_writes_removed", "Dropped-write records (writes that produced no row, shown on the Unexplained page) older than the window start."},
		{"prune.coverage_before", "Coverage intervals read, every org."},
		{"prune.coverage_after", "Coverage intervals left after merging and trimming."},
		{"prune.coverage_merged", "Backfilled intervals folded into another of their stream."},
		{"prune.coverage_cut", "Backfilled intervals that crossed the window start and now start there."},
		{"prune.coverage_dropped", "Intervals that ended before the window start."},
		{"prune.duration_us", "Time to plan and, with `--yes`, apply the prune, in microseconds (the line's `duration_ms` also counts start-up)."},
	}
}
