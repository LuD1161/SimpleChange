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
	mu        sync.Mutex
	runs      map[string]uint64
	runNs     map[string]uint64
	reopened  map[string]uint64
	written   uint64
	deleted   uint64
	lookups   uint64
	errors    uint64
	lastMode  string
	lastNs    uint64
	ReadStore atomic.Uint64 // events read from a stored answer
	ReadLive  atomic.Uint64 // events attributed in full: no stored answer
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
	t.lookups += uint64(r.Lookups)
	t.lastMode, t.lastNs = mode, uint64(r.Duration/time.Nanosecond)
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
		"engine_version":  EngineVersion,
		"runs":            cp(t.runs),
		"run_ns":          cp(t.runNs),
		"reopened":        cp(t.reopened),
		"answers_written": t.written,
		"answers_deleted": t.deleted,
		"link_lookups":    t.lookups,
		"errors":          t.errors,
		"last_mode":       t.lastMode,
		"last_ns":         t.lastNs,
		"read_stored":     t.ReadStore.Load(),
		"read_full":       t.ReadLive.Load(),
	}
}
