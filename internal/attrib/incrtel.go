package attrib

import (
	"sync"
	"sync/atomic"
	"time"
)

// IncrTelemetry counts what the stored-answer runs did (ADR-0022): runs by
// mode, answers written and deleted, answers reopened by trigger, link
// lookups, durations, and on read how many events were served from stored
// answers and how many attributed in full because none was stored.
// Updates are rare (one per command), so a mutex is cheap; the per-event
// read counters are atomics.
type IncrTelemetry struct {
	mu         sync.Mutex
	runs       map[string]uint64
	runNs      map[string]uint64
	reopened   map[string]uint64
	written    uint64
	deleted    uint64
	newAns     uint64
	reopenedEx uint64
	lookups    uint64
	errors     uint64
	lastMode   string
	lastNs     uint64
	writeNs    uint64
	workers    int
	ReadStore  atomic.Uint64 // events read from a stored answer
	ReadLive   atomic.Uint64 // events attributed in full: no stored answer
}

func (t *IncrTelemetry) record(r *UpdateResult, err error) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.runs == nil {
		t.runs, t.runNs, t.reopened = map[string]uint64{}, map[string]uint64{}, map[string]uint64{}
	}
	if err != nil {
		t.errors++
	}
	mode := r.Mode
	if mode == "" {
		mode = "error"
	}
	t.runs[mode]++
	t.runNs[mode] += uint64(r.Duration / time.Nanosecond)
	for k, v := range r.Reopened {
		t.reopened[k] += uint64(v)
	}
	t.written += uint64(r.Attributed)
	t.deleted += uint64(r.Deleted)
	t.newAns += uint64(r.New)
	t.reopenedEx += uint64(r.ReopenedExisting)
	t.lookups += uint64(r.Lookups)
	t.lastMode, t.lastNs = mode, uint64(r.Duration/time.Nanosecond)
	t.writeNs += uint64(r.Write / time.Nanosecond)
	if r.Workers > 0 {
		t.workers = r.Workers
	}
}

func (t *IncrTelemetry) read(stored bool) {
	if t == nil {
		return
	}
	if stored {
		t.ReadStore.Add(1)
	} else {
		t.ReadLive.Add(1)
	}
}

// Snapshot is the counters as plain values, for the telemetry file.
func (t *IncrTelemetry) Snapshot() map[string]any {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	cp := func(m map[string]uint64) map[string]uint64 {
		out := make(map[string]uint64, len(m))
		for k, v := range m {
			out[k] = v
		}
		return out
	}
	return map[string]any{
		"engine_version":   EngineVersion,
		"runs":             cp(t.runs),
		"run_ns":           cp(t.runNs),
		"reopened":         cp(t.reopened),
		"answers_written":  t.written,
		"answers_deleted":  t.deleted,
		"answers_new":      t.newAns,
		"answers_reopened": t.reopenedEx,
		"link_lookups":     t.lookups,
		"errors":           t.errors,
		"last_mode":        t.lastMode,
		"last_ns":          t.lastNs,
		"write_ns":         t.writeNs,
		"fill_workers":     t.workers,
		"read_stored":      t.ReadStore.Load(),
		"read_full":        t.ReadLive.Load(),
	}
}

// IncrTelemetryFields documents the stored_answers telemetry keys
// (docs/telemetry.md is generated from it).
func IncrTelemetryFields() [][2]string {
	return [][2]string{
		{"stored_answers.engine_version", "The attribution engine version stored answers are worked out under (ADR-0022). Set on `timeline attribute`, `show`, `export`, `serve` and `timeline ingest` with a database store."},
		{"stored_answers.runs.<mode>", "Stored-answer updates by mode: `current` (nothing new), `incremental` (changes since the last run), `fill` (first fill, or one resumed), `rebuild` (engine version changed), `refill` (an incremental run found at least 100,000 answers to work out, a fifth or more of the store, and rebuilt every answer with the fill's bulk writes instead), `skipped` (ingest on a store not filled yet), `error`."},
		{"stored_answers.run_ns.<mode>", "Wall time of those updates, in nanoseconds."},
		{"stored_answers.reopened.<trigger>", "Answers worked out again, by what brought them back: `row` (the change itself was stored or replaced), `K` (a session for an access key or sign-in key they read), `A` (a session ARN), `R` (a web identity role joined or left the role set), `U` (an IAM user's rows), `reopen` (deletion records of session cleanup and retention), `config` (an --owners or --platform-role change). An answer reached by two triggers counts under both."},
		{"stored_answers.answers_written", "Answers written."},
		{"stored_answers.answers_deleted", "Answers removed because their change is no longer stored."},
		{"stored_answers.answers_new", "Answers written for changes stored since the mark (or replaced)."},
		{"stored_answers.answers_reopened", "Stored answers recomputed because a link they recorded changed, not counting new changes; by reason, see reopened.<trigger>."},
		{"stored_answers.link_lookups", "Link index lookups, those that found nothing included."},
		{"stored_answers.errors", "Updates that failed (the command then attributes in full, or ingest leaves it to the next command)."},
		{"stored_answers.last_mode", "The last update's mode."},
		{"stored_answers.last_ns", "The last update's wall time, in nanoseconds."},
		{"stored_answers.write_ns", "Time the updates spent in the store's answer writes, in nanoseconds; the rest of run_ns is reading events and working answers out, which a fill or refill does on several goroutines while one writes."},
		{"stored_answers.fill_workers", "Goroutines the last fill or refill worked answers out on: one per CPU the process may use (GOMAXPROCS), at most 8. 0 when no fill or refill ran."},
		{"stored_answers.read_stored", "Events printed from a stored answer (manual rows and flags worked out at read)."},
		{"stored_answers.read_full", "Events attributed with the full engine because no answer was stored or it could not be read. Expected 0."},
		{"stored_answers.read_choice.attr_read_stored", "Commands that chose stored answers."},
		{"stored_answers.read_choice.attr_read_full_engine", "Commands that used the full engine instead (the reason is on stderr)."},
		{"stored_answers.manual_matches.<principal>", "Answers a manual row changed, by the row's principal kind: access_key, session_arn, iam_user, role, account."},
	}
}
