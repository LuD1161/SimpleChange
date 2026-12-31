package sqlitestore

import (
	"sync"
	"sync/atomic"
)

// Telemetry holds the SQLite store counters of one run, in memory, for the
// run's summary line (docs/telemetry.md). A write transaction adds one to
// an atomic counter after it commits; nothing is written per call, and the
// file size is read once, when the store closes. All methods accept a nil
// receiver and then do nothing.
type Telemetry struct {
	MigrationsApplied atomic.Uint64 // migrations db migrate applied
	SchemaVersion     atomic.Int64  // schema version after db migrate
	AccountUpserts    atomic.Uint64 // accounts inserted or updated
	GenerationBumps   atomic.Uint64 // org generation increments
	WriteTxs          atomic.Uint64 // write transactions committed
	BusyRetries       atomic.Uint64 // write transactions run again after SQLITE_BUSY
	DBBytes           atomic.Uint64 // database file (+ WAL) size when the store closed
	VacuumedPages     atomic.Uint64 // pages the prunes returned to the file system
	SessionMerges     atomic.Uint64 // MergeSessions calls that moved staged sessions
	SessionsMerged    atomic.Uint64 // staged sessions those merges moved
	SessionsChanged   atomic.Uint64 // of those, sessions inserted or changed (not already stored alike)
	AnswerReopens     atomic.Uint64 // deletion records session cleanup wrote (expected 0, ADR-0022)
	AnswersPruned     atomic.Uint64 // stored attribution answers retention deleted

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
		"migrations_applied":      t.MigrationsApplied.Load(),
		"account_upserts":         t.AccountUpserts.Load(),
		"generation_bumps":        t.GenerationBumps.Load(),
		"sqlite_write_txs":        t.WriteTxs.Load(),
		"sqlite_busy_retries":     t.BusyRetries.Load(),
		"sqlite_db_bytes":         t.DBBytes.Load(),
		"sqlite_vacuumed_pages":   t.VacuumedPages.Load(),
		"sqlite_session_merges":   t.SessionMerges.Load(),
		"sqlite_sessions_merged":  t.SessionsMerged.Load(),
		"sqlite_sessions_changed": t.SessionsChanged.Load(),
		"sqlite_answer_reopens":   t.AnswerReopens.Load(),
		"sqlite_answers_pruned":   t.AnswersPruned.Load(),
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

// TelemetryFields documents the SQLite-only counters, for docs/telemetry.md.
// The counters both database stores share (store.migrations_applied,
// store.cursor_saves, ...) are documented once, with the Postgres ones.
func TelemetryFields() [][2]string {
	return [][2]string{
		{"store.sqlite_write_txs", "SQLite only: write transactions committed (one per write batch, cursor save, coverage interval, account upsert, generation bump and applied prune)."},
		{"store.sqlite_busy_retries", "SQLite only: write transactions run again because another process held the database's write lock past the busy timeout (at most 3 per transaction). Writes inside one process queue and never count here."},
		{"store.sqlite_db_bytes", "SQLite only: size in bytes of the database file, plus its -wal file if one is left, when the command closed the store."},
		{"store.sqlite_answer_reopens", "SQLite only: deletion records session cleanup wrote because a stored attribution answer recorded a deleted session's access key or session ARN (ADR-0022 section 4). Expected 0: a non-zero count means the cleanup rules and the answers disagree."},
		{"store.sqlite_answers_pruned", "SQLite only: stored attribution answers retention deleted with their events' rows."},
		{"store.sqlite_session_merges", "SQLite only: merges that moved the sessions an ingest staged in `sc_sessions_staged` into `sc_sessions` (ADR-0021)."},
		{"store.sqlite_sessions_merged", "SQLite only: staged sessions those merges moved."},
		{"store.sqlite_sessions_changed", "SQLite only: of the sessions merged, those inserted or changed; the rest were stored already, alike (a re-delivery)."},
		{"store.sqlite_vacuumed_pages", "SQLite only: free pages `PRAGMA incremental_vacuum` returned to the file system after `db prune --yes`, or after an ingest whose session prune left a quarter of the file free."},
	}
}
