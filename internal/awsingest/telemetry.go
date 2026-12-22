package awsingest

import (
	"encoding/json"
	"io"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Stats are cheap in-memory counters for one backfill run. They stay off the
// hot path: the loop bumps atomics and records coverage under a short-held
// lock, and the aggregate is serialized once at the end (WriteTelemetry). No
// per-event synchronous I/O, so telemetry cannot slow the backfill it measures.
type Stats struct {
	Pages     atomic.Int64
	Events    atomic.Int64
	Throttles atomic.Int64
	Resumes   atomic.Int64
	// StoreResumed and StoreSkipped count streams a store-mode run began from a
	// saved cursor, and streams it skipped as already read to the end (ADR-0008).
	StoreResumed atomic.Int64
	StoreSkipped atomic.Int64
	// MissingRecord counts events a page returned with no CloudTrailEvent body,
	// which are skipped. A non-zero value flags a decode or API surprise.
	MissingRecord atomic.Int64

	mu       sync.Mutex
	coverage map[string]*Coverage // cursor scope -> how far back it reached
}

// Coverage records how far back one stream (account/region/class) reached and
// whether it drained, feeding the per-region gap metric.
type Coverage struct {
	Scope      string    `json:"scope"`
	OldestSeen time.Time `json:"oldest_seen"`
	Events     int64     `json:"events"`
	Complete   bool      `json:"complete"`
}

func newStats() *Stats { return &Stats{coverage: map[string]*Coverage{}} }

// note folds one observation about a scope into its coverage. events is the
// number of new events seen since the last note for this scope.
func (s *Stats) note(scope string, oldest time.Time, events int64, complete bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.coverage[scope]
	if c == nil {
		c = &Coverage{Scope: scope, OldestSeen: oldest}
		s.coverage[scope] = c
	}
	if !oldest.IsZero() && (c.OldestSeen.IsZero() || oldest.Before(c.OldestSeen)) {
		c.OldestSeen = oldest
	}
	c.Events += events
	c.Complete = complete
}

// Coverage returns a snapshot of per-scope coverage, sorted by scope.
func (s *Stats) Coverage() []Coverage {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Coverage, 0, len(s.coverage))
	for _, c := range s.coverage {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Scope < out[j].Scope })
	return out
}

// Snapshot returns the run's counters and coverage as a map, for folding into
// the standard per-run telemetry summary (under Store["backfill"]).
func (s *Stats) Snapshot() map[string]any {
	return map[string]any{
		"pages":                 s.Pages.Load(),
		"events":                s.Events.Load(),
		"throttles":             s.Throttles.Load(),
		"resumes":               s.Resumes.Load(),
		"streams_resumed":       s.StoreResumed.Load(),
		"streams_skipped":       s.StoreSkipped.Load(),
		"events_missing_record": s.MissingRecord.Load(),
		"coverage":              s.Coverage(),
	}
}

// WriteTelemetry appends one JSON summary line for the run. Call once, at the
// end. now defaults to time.Now.
func (s *Stats) WriteTelemetry(w io.Writer, started time.Time, now func() time.Time) error {
	if now == nil {
		now = time.Now
	}
	elapsed := now().Sub(started).Seconds()
	events := s.Events.Load()
	var eps float64
	if elapsed > 0 {
		eps = float64(events) / elapsed
	}
	rec := struct {
		Op             string     `json:"op"`
		Pages          int64      `json:"pages"`
		Events         int64      `json:"events"`
		EventsPerSec   float64    `json:"events_per_sec"`
		Throttles      int64      `json:"throttles"`
		Resumes        int64      `json:"resumes"`
		StreamsResumed int64      `json:"streams_resumed"`
		StreamsSkipped int64      `json:"streams_skipped"`
		MissingRecord  int64      `json:"events_missing_record"`
		ElapsedSec     float64    `json:"elapsed_seconds"`
		Coverage       []Coverage `json:"coverage"`
	}{
		Op:             "backfill",
		Pages:          s.Pages.Load(),
		Events:         events,
		EventsPerSec:   eps,
		Throttles:      s.Throttles.Load(),
		Resumes:        s.Resumes.Load(),
		StreamsResumed: s.StoreResumed.Load(),
		StreamsSkipped: s.StoreSkipped.Load(),
		MissingRecord:  s.MissingRecord.Load(),
		ElapsedSec:     elapsed,
		Coverage:       s.Coverage(),
	}
	return json.NewEncoder(w).Encode(&rec)
}
