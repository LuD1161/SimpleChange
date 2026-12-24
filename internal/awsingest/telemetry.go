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
	// Retries counts LookupEvents calls retried after a throttle or a
	// transient failure; Throttles is the throttled subset.
	Retries atomic.Int64
	Resumes atomic.Int64
	// StoreResumed and StoreSkipped count streams a store-mode run began from a
	// saved cursor, and streams it skipped as already read to the end (ADR-0008).
	StoreResumed atomic.Int64
	StoreSkipped atomic.Int64
	// MissingRecord counts events a page returned with no CloudTrailEvent body,
	// which are skipped. A non-zero value flags a decode or API surprise.
	MissingRecord atomic.Int64

	// The trail reader's counters (source "trail"): streams found, S3 list
	// calls, log files read and their bytes as stored (compressed), files
	// that were not CloudTrail log files and were skipped, and files skipped
	// because a saved read position was past them. Pages counts files read
	// and Events their records.
	Streams atomic.Int64
	// StreamsExcluded counts streams of the selected accounts the region
	// filter left out; AccountsExcluded the account directories the account
	// filter left out (their regions are never listed).
	StreamsExcluded      atomic.Int64
	AccountsExcluded     atomic.Int64
	ListCalls            atomic.Int64
	ObjectsRead          atomic.Int64
	ObjectBytes          atomic.Int64
	ObjectsMalformed     atomic.Int64
	ObjectsResumeSkipped atomic.Int64
	// ObjectsSinceLastRun counts files read in store mode that sort above the
	// stream's saved position: delivered after the previous run.
	ObjectsSinceLastRun atomic.Int64
	// ObjectsOverlapReread counts files read again because they sit within
	// the overlap just below a stream's saved position (a late landing
	// there would otherwise be missed). Rereads change no rows.
	ObjectsOverlapReread atomic.Int64
	trailNanos           atomic.Int64

	source   string // SourceLookup or SourceTrail; set at construction
	mu       sync.Mutex
	coverage map[string]*Coverage    // cursor scope -> how far back it reached
	regions  map[string]*RegionStats // account/region -> that region's counters
}

// RegionStats are one account+region's counters. Run creates the entry before
// the region's goroutine starts, so the hot path only bumps atomics.
type RegionStats struct {
	account, region string

	Pages     atomic.Int64
	Events    atomic.Int64
	Throttles atomic.Int64
	Retries   atomic.Int64
	durNanos  atomic.Int64
}

func (r *RegionStats) addDuration(d time.Duration) { r.durNanos.Add(int64(d)) }

// RegionSummary is the serialized form of one account+region's counters.
// DurationSec is the time that region's streams took, on the run's clock.
type RegionSummary struct {
	Account     string  `json:"account"`
	Region      string  `json:"region"`
	Pages       int64   `json:"pages"`
	Events      int64   `json:"events"`
	Throttles   int64   `json:"throttles"`
	Retries     int64   `json:"retries"`
	DurationSec float64 `json:"duration_seconds"`
}

// Coverage records how far back one stream (account/region/class) reached and
// whether it drained, feeding the per-region gap metric.
type Coverage struct {
	Scope      string    `json:"scope"`
	OldestSeen time.Time `json:"oldest_seen"`
	Events     int64     `json:"events"`
	Complete   bool      `json:"complete"`
}

// The two places a backfill reads history from, as telemetry names them.
const (
	SourceLookup = "lookup" // CloudTrail LookupEvents
	SourceTrail  = "trail"  // a trail's log files in S3
)

func newStats() *Stats {
	return &Stats{source: SourceLookup, coverage: map[string]*Coverage{}, regions: map[string]*RegionStats{}}
}

// region returns the counters for account+region, creating them on first use.
func (s *Stats) region(account, region string) *RegionStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := account + "/" + region
	r := s.regions[k]
	if r == nil {
		r = &RegionStats{account: account, region: region}
		s.regions[k] = r
	}
	return r
}

// Regions returns a snapshot of the per account+region counters, sorted.
func (s *Stats) Regions() []RegionSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]RegionSummary, 0, len(s.regions))
	for _, r := range s.regions {
		out = append(out, RegionSummary{
			Account: r.account, Region: r.region,
			Pages: r.Pages.Load(), Events: r.Events.Load(),
			Throttles: r.Throttles.Load(), Retries: r.Retries.Load(),
			DurationSec: time.Duration(r.durNanos.Load()).Seconds(),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Account != out[j].Account {
			return out[i].Account < out[j].Account
		}
		return out[i].Region < out[j].Region
	})
	return out
}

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
	m := map[string]any{
		"source":                s.source,
		"pages":                 s.Pages.Load(),
		"events":                s.Events.Load(),
		"throttles":             s.Throttles.Load(),
		"retries":               s.Retries.Load(),
		"resumes":               s.Resumes.Load(),
		"streams_resumed":       s.StoreResumed.Load(),
		"streams_skipped":       s.StoreSkipped.Load(),
		"events_missing_record": s.MissingRecord.Load(),
		"coverage":              s.Coverage(),
		"regions":               s.Regions(),
	}
	if s.source == SourceTrail {
		m["streams"] = s.Streams.Load()
		m["streams_selected"] = s.Streams.Load()
		m["streams_excluded"] = s.StreamsExcluded.Load()
		m["accounts_excluded"] = s.AccountsExcluded.Load()
		m["list_calls"] = s.ListCalls.Load()
		m["objects_read"] = s.ObjectsRead.Load()
		m["object_bytes"] = s.ObjectBytes.Load()
		m["objects_malformed"] = s.ObjectsMalformed.Load()
		m["objects_resume_skipped"] = s.ObjectsResumeSkipped.Load()
		m["objects_since_last_run"] = s.ObjectsSinceLastRun.Load()
		m["objects_overlap_reread"] = s.ObjectsOverlapReread.Load()
		m["trail_seconds"] = time.Duration(s.trailNanos.Load()).Seconds()
	}
	return m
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
		Op             string          `json:"op"`
		Pages          int64           `json:"pages"`
		Events         int64           `json:"events"`
		EventsPerSec   float64         `json:"events_per_sec"`
		Throttles      int64           `json:"throttles"`
		Retries        int64           `json:"retries"`
		Resumes        int64           `json:"resumes"`
		StreamsResumed int64           `json:"streams_resumed"`
		StreamsSkipped int64           `json:"streams_skipped"`
		MissingRecord  int64           `json:"events_missing_record"`
		ElapsedSec     float64         `json:"elapsed_seconds"`
		Coverage       []Coverage      `json:"coverage"`
		Regions        []RegionSummary `json:"regions"`
	}{
		Op:             "backfill",
		Pages:          s.Pages.Load(),
		Events:         events,
		EventsPerSec:   eps,
		Throttles:      s.Throttles.Load(),
		Retries:        s.Retries.Load(),
		Resumes:        s.Resumes.Load(),
		StreamsResumed: s.StoreResumed.Load(),
		StreamsSkipped: s.StoreSkipped.Load(),
		MissingRecord:  s.MissingRecord.Load(),
		ElapsedSec:     elapsed,
		Coverage:       s.Coverage(),
		Regions:        s.Regions(),
	}
	return json.NewEncoder(w).Encode(&rec)
}
