package pgstore

import (
	"sync"
	"sync/atomic"
)

// Telemetry holds the Postgres store counters of one run, in memory, for
// the run's summary line (docs/telemetry.md). Nothing is written per call.
// All methods accept a nil receiver and then do nothing.
type Telemetry struct {
	MigrationsApplied atomic.Uint64 // migrations db migrate applied
	SchemaVersion     atomic.Int64  // schema version after db migrate
	RuntimeGrants     atomic.Uint64 // tables the runtime role was granted rights on
	AccountUpserts    atomic.Uint64 // accounts inserted or updated
	GenerationBumps   atomic.Uint64 // org generation increments
	TxRetries         atomic.Uint64 // batch transactions run again after a serialization failure or deadlock
	PartitionsEnsured atomic.Uint64 // months whose partitions a batch created or found (once per month per process)
	// strings added to sc_session_strings by committed write batches
	SessionStringsAdded atomic.Uint64
	// rows and sessions in the DEFAULT partitions at the end of an ingest
	DefaultPartitionRows atomic.Uint64
	// deletion records session cleanup wrote (expected 0, ADR-0022)
	AnswerReopens atomic.Uint64
	// stored attribution answers retention deleted
	AnswersPruned atomic.Uint64

	// Cursor saves happen once per page read, not per event, so a
	// mutex-guarded map is cheap enough here.
	mu              sync.Mutex
	cursorSaves     map[string]uint64 // scope -> successful saves
	cursorSaveFails uint64
}

func (t *Telemetry) cursorSave(scope string, failed bool) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if failed {
		t.cursorSaveFails++
		return
	}
	if t.cursorSaves == nil {
		t.cursorSaves = map[string]uint64{}
	}
	t.cursorSaves[scope]++
}

// Snapshot is the counters for the summary line's store object; nil for a
// nil receiver.
func (t *Telemetry) Snapshot() map[string]any {
	if t == nil {
		return nil
	}
	s := map[string]any{
		"migrations_applied":     t.MigrationsApplied.Load(),
		"runtime_grants":         t.RuntimeGrants.Load(),
		"account_upserts":        t.AccountUpserts.Load(),
		"generation_bumps":       t.GenerationBumps.Load(),
		"tx_retries":             t.TxRetries.Load(),
		"partitions_ensured":     t.PartitionsEnsured.Load(),
		"default_partition_rows": t.DefaultPartitionRows.Load(),
		"session_strings_added":  t.SessionStringsAdded.Load(),
		"answer_reopens":         t.AnswerReopens.Load(),
		"answers_pruned":         t.AnswersPruned.Load(),
	}
	if v := t.SchemaVersion.Load(); v > 0 {
		s["schema_version"] = v
	}
	t.mu.Lock()
	saves := make(map[string]uint64, len(t.cursorSaves))
	for k, v := range t.cursorSaves {
		saves[k] = v
	}
	s["cursor_save_errors"] = t.cursorSaveFails
	t.mu.Unlock()
	s["cursor_saves"] = saves
	return s
}

// TelemetryFields documents the counters, for docs/telemetry.md.
func TelemetryFields() [][2]string {
	return [][2]string{
		{"store.backend", "Where the command keeps its state: `jsonl` (the snapshot file), `postgres`, or `sqlite` (a sqlite: database URL, docs/sqlite.md); `none` when `db migrate` was given no database URL. Every summary line has it."},
		{"store.migrations_applied", "Postgres and SQLite: migrations `db migrate` applied in this run; 0 when the schema was already current."},
		{"store.schema_version", "Postgres and SQLite: the schema version after `db migrate`."},
		{"store.runtime_grants", "Postgres only: tables `db migrate` granted the runtime role (`database.runtime_role`) rights on."},
		{"store.account_upserts", "Postgres and SQLite: connected AWS accounts inserted or updated."},
		{"store.cursor_saves.<scope>", "Postgres and SQLite: ingest cursors saved, per stream (`<account>/<region>/<event class>`). The key includes the AWS account id."},
		{"store.cursor_save_errors", "Postgres and SQLite: cursor saves that failed."},
		{"store.generation_bumps", "Postgres and SQLite: increments of the organisation's store generation (one per write batch that changed the organisation's rows or sessions, one per new coverage interval, and one per organisation per applied `db prune`). A bump inside a transaction counts when the statement succeeds, even if the transaction later rolls back; the same holds for `store.cursor_saves`."},
		{"store.tx_retries", "Postgres only: write-batch transactions run again after a serialization failure or a deadlock (at most 3 per batch)."},
		{"store.partitions_ensured", "Postgres only: months whose partitions (timeline rows and sessions) a write batch created or found present, once per month per process."},
		{"store.session_strings_added", "Postgres only: strings (accounts, roles, session ARN prefixes, providers, callers) write batches added to an organisation's session dictionary, sc_session_strings (ADR-0020). It grows with new roles and accounts, not with sessions."},
		{"store.default_partition_rows", "Postgres only, ingest: rows and sessions in the DEFAULT partitions at the end of the run. Ingest creates each month's partition before writing to it, so anything above 0 is a bug."},
		{"store.answer_reopens", "Postgres only: deletion records session cleanup wrote because a stored attribution answer recorded a deleted session's access key or session ARN (ADR-0022 section 4). Expected 0: a non-zero count means the cleanup rules and the answers disagree."},
		{"store.answers_pruned", "Postgres only: stored attribution answers retention deleted with their events' rows."},
	}
}
