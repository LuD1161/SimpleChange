package telemetry

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// latBuckets is the number of power-of-two latency buckets in microseconds:
// bucket i counts latencies in [2^(i-1), 2^i) µs, bucket 0 those under 1 µs,
// and the last everything from 2^(latBuckets-2) µs (about 67 s) on.
const latBuckets = 28

type routeStats struct {
	requests               atomic.Uint64
	s2xx, s3xx, s4xx, s5xx atomic.Uint64
	latencySumMicros       atomic.Uint64
	latency                [latBuckets]atomic.Uint64
	responseBytes          atomic.Uint64
}

// Serve holds the counters of one `simple-change serve` run: per route, the
// request count, status classes and a latency histogram. Observe does a few
// atomic adds and no I/O; the summary is written once, at exit.
//
// All methods accept a nil receiver and then do nothing, so the server can
// run with telemetry off; the serve benchmarks compare the two.
type Serve struct {
	names  []string
	routes []routeStats
}

// NewServe starts the counters for the given route names. Route i of Observe
// is names[i].
func NewServe(names []string) *Serve {
	return &Serve{names: names, routes: make([]routeStats, len(names))}
}

// Observe counts one request of route i.
func (s *Serve) Observe(i, status int, d time.Duration, bytes int) {
	if s == nil || i < 0 || i >= len(s.routes) {
		return
	}
	r := &s.routes[i]
	r.requests.Add(1)
	switch {
	case status >= 500:
		r.s5xx.Add(1)
	case status >= 400:
		r.s4xx.Add(1)
	case status >= 300:
		r.s3xx.Add(1)
	default:
		r.s2xx.Add(1)
	}
	us := uint64(0)
	if d > 0 {
		us = uint64(d / time.Microsecond)
	}
	r.latencySumMicros.Add(us)
	r.latency[latBucketUS(us)].Add(1)
	if bytes > 0 {
		r.responseBytes.Add(uint64(bytes))
	}
}

// RouteSummary is one route's numbers in the summary line.
type RouteSummary struct {
	Requests      uint64            `json:"requests"`
	Status        map[string]uint64 `json:"status"`
	LatencyUSSum  uint64            `json:"latency_us_sum"`
	LatencyUS     map[string]uint64 `json:"latency_us_histogram,omitempty"`
	ResponseBytes uint64            `json:"response_bytes"`
}

// OrgSummary is one org's headline numbers at exit: the
// share of changes that are unexplained is a first-class metric.
type OrgSummary struct {
	Changes          int      `json:"changes"`
	Unexplained      int      `json:"unexplained"`
	UnexplainedShare *float64 `json:"unexplained_share"`
	BackfillRead     float64  `json:"backfill_read_share"`
	NoRule           int      `json:"no_rule"`
	NotStored        int      `json:"not_stored"`
	// IndexBuilds counts Unexplained index builds (one per store
	// generation), IndexBuildsAhead those started by serve itself before
	// a request asked; IndexBuildMSLast and IndexBuildMSMax are their
	// wall times.
	IndexBuilds      int   `json:"index_builds"`
	IndexBuildsAhead int   `json:"index_builds_ahead"`
	IndexBuildMSLast int64 `json:"index_build_ms_last"`
	IndexBuildMSMax  int64 `json:"index_build_ms_max"`
}

// ServeSummary is the serve part of a summary line.
type ServeSummary struct {
	Routes map[string]RouteSummary `json:"routes"`
	Orgs   map[string]OrgSummary   `json:"orgs,omitempty"`
}

// Summary returns the serve counters; orgs may be nil.
func (s *Serve) Summary(orgs map[string]OrgSummary) *ServeSummary {
	if s == nil {
		return nil
	}
	out := &ServeSummary{Routes: map[string]RouteSummary{}, Orgs: orgs}
	for i, n := range s.names {
		r := &s.routes[i]
		rs := RouteSummary{
			Requests: r.requests.Load(),
			Status: map[string]uint64{"2xx": r.s2xx.Load(), "3xx": r.s3xx.Load(),
				"4xx": r.s4xx.Load(), "5xx": r.s5xx.Load()},
			LatencyUSSum: r.latencySumMicros.Load(), ResponseBytes: r.responseBytes.Load(),
		}
		for b := range r.latency {
			if v := r.latency[b].Load(); v > 0 {
				if rs.LatencyUS == nil {
					rs.LatencyUS = map[string]uint64{}
				}
				rs.LatencyUS[latLabel(b)] = v
			}
		}
		out.Routes[n] = rs
	}
	return out
}

func latBucketUS(us uint64) int { return min(bits.Len64(us), latBuckets-1) }

// LatencyBuckets is the number of buckets of LatencyBucket: the same
// power-of-two microsecond buckets as serve's route latencies, so every
// latency histogram in a summary reads the same way.
const LatencyBuckets = latBuckets

// LatencyBucket returns the bucket of d: bucket i counts latencies in
// [2^(i-1), 2^i) µs, bucket 0 those under 1 µs, the last everything from
// 2^(LatencyBuckets-2) µs on.
func LatencyBucket(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	return latBucketUS(uint64(d / time.Microsecond))
}

// LatencyLabel names bucket i of LatencyBucket: lt_1, lt_2, ... ge_67108864.
func LatencyLabel(i int) string { return latLabel(i) }

func latLabel(i int) string {
	if i == latBuckets-1 {
		return fmt.Sprintf("ge_%d", uint64(1)<<(i-1))
	}
	return fmt.Sprintf("lt_%d", uint64(1)<<i)
}

// OnboardingSchema names the onboarding log's line format.
const OnboardingSchema = "simple-change.onboarding.v1"

// Onboarding events.
const (
	// EventConnected is written by the first `timeline ingest` of an org:
	// the moment the user connected an account and the backfill began.
	EventConnected = "connected"
	// EventFirstUnexplainedShown is written the first time the page or the
	// API shows the org at least one unexplained change.
	EventFirstUnexplainedShown = "first_unexplained_shown"
)

// OnboardingLine is one line of the onboarding log: when an
// org connected, and how long it took until it first saw an unexplained
// change, the time-to-first-insight metric.
type OnboardingLine struct {
	Schema string    `json:"schema"`
	Org    string    `json:"org_id"`
	Event  string    `json:"event"`
	At     time.Time `json:"at"`
	Run    Run       `json:"run"`
	// The fields below are set on first_unexplained_shown.
	ConnectedAt *time.Time `json:"connected_at,omitempty"`
	// TimeToFirstInsightMS is from connected_at to at; absent when the org
	// has no connected line (it was ingested by a build older than this log).
	TimeToFirstInsightMS *int64   `json:"time_to_first_insight_ms,omitempty"`
	Via                  string   `json:"via,omitempty"` // page or api
	Changes              int      `json:"changes,omitempty"`
	Unexplained          int      `json:"unexplained,omitempty"`
	UnexplainedShare     *float64 `json:"unexplained_share,omitempty"`
	BackfillRead         *float64 `json:"backfill_read_share,omitempty"`
}

// OnboardingFields documents the onboarding log, for docs/telemetry.md.
func OnboardingFields() [][2]string {
	return [][2]string{
		{"org_id", "The org the line is about."},
		{"event", "`connected` (the org's first `timeline ingest`: an account was connected and its backfill began) or `first_unexplained_shown` (the page or API first showed the org an unexplained change). Each is written once per org."},
		{"at", "When the event happened (UTC)."},
		{"run", "The run that wrote the line: run_id, command, args, version, machine, as in the summary line."},
		{"connected_at", "On first_unexplained_shown: the org's connected time."},
		{"time_to_first_insight_ms", "On first_unexplained_shown: milliseconds from connected_at to at. The target is under 30 minutes. Absent when the org has no connected line."},
		{"via", "On first_unexplained_shown: page or api, whichever showed it."},
		{"changes", "On first_unexplained_shown: successful changes stored for the org at that moment."},
		{"unexplained", "On first_unexplained_shown: of those, unexplained."},
		{"unexplained_share", "On first_unexplained_shown: unexplained / changes."},
		{"backfill_read_share", "On first_unexplained_shown: mean share of the backfill window read over the org's accounts and regions."},
	}
}

// Onboarding is the onboarding log of one state directory. It reads the log
// once and then appends to it; it is safe for concurrent use.
type Onboarding struct {
	path      string
	mu        sync.Mutex
	connected map[string]time.Time
	shown     map[string]OnboardingLine
}

// OpenOnboarding reads the log at path; a missing file is an empty log.
// Lines that do not parse are skipped, so a damaged line never blocks a run.
func OpenOnboarding(path string) (*Onboarding, error) {
	o := &Onboarding{path: path, connected: map[string]time.Time{}, shown: map[string]OnboardingLine{}}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return o, nil
	}
	if err != nil {
		return nil, fmt.Errorf("telemetry: %w", err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		var l OnboardingLine
		if json.Unmarshal(sc.Bytes(), &l) != nil || l.Schema != OnboardingSchema {
			continue
		}
		switch l.Event {
		case EventConnected:
			if _, ok := o.connected[l.Org]; !ok {
				o.connected[l.Org] = l.At
			}
		case EventFirstUnexplainedShown:
			if _, ok := o.shown[l.Org]; !ok {
				o.shown[l.Org] = l
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("telemetry: %s: %w", path, err)
	}
	return o, nil
}

// ConnectedAt returns when org connected.
func (o *Onboarding) ConnectedAt(org string) (time.Time, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	t, ok := o.connected[org]
	return t, ok
}

// Shown returns the line that recorded org's first unexplained change, or
// nil when it has not seen one yet.
func (o *Onboarding) Shown(org string) *OnboardingLine {
	o.mu.Lock()
	defer o.mu.Unlock()
	l, ok := o.shown[org]
	if !ok {
		return nil
	}
	return &l
}

// Connect records that org connected at `at`, unless it already has.
func (o *Onboarding) Connect(org string, at time.Time, run Run) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.connected[org]; ok {
		return nil
	}
	l := OnboardingLine{Schema: OnboardingSchema, Org: org, Event: EventConnected, At: at.UTC(), Run: run}
	if err := o.append(&l); err != nil {
		return err
	}
	o.connected[org] = l.At
	return nil
}

// FirstShown records the first unexplained change shown to org, once. It
// fills Schema, Org, Event, ConnectedAt and TimeToFirstInsightMS and returns
// the line written, or nil when org had seen one already.
func (o *Onboarding) FirstShown(org string, l OnboardingLine) (*OnboardingLine, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.shown[org]; ok {
		return nil, nil
	}
	l.Schema, l.Org, l.Event, l.At = OnboardingSchema, org, EventFirstUnexplainedShown, l.At.UTC()
	if c, ok := o.connected[org]; ok {
		ms := l.At.Sub(c).Milliseconds()
		l.ConnectedAt, l.TimeToFirstInsightMS = &c, &ms
	}
	// Marked before writing: a failed write is reported once, never retried
	// on every request.
	o.shown[org] = l
	if err := o.append(&l); err != nil {
		return nil, err
	}
	return &l, nil
}

func (o *Onboarding) append(l *OnboardingLine) error {
	if err := os.MkdirAll(filepath.Dir(o.path), 0o755); err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	f, err := os.OpenFile(o.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	b, err := json.Marshal(l)
	if err == nil {
		_, err = f.Write(append(b, '\n'))
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("telemetry: %w", err)
	}
	return nil
}
