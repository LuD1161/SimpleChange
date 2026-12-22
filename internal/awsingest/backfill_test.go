package awsingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	ct "github.com/LuD1161/SimpleChange/internal/cloudtrail"
)

const testAccount = "111111111111"

// --- test doubles -----------------------------------------------------------

// fakeClock advances only when sleep is called, so a test can assert how much
// simulated time a rate-limited run takes without waiting in real life.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) sleep(_ context.Context, d time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d > 0 {
		c.t = c.t.Add(d)
	}
	return nil
}

type fakePage struct {
	events []cttypes.Event
	next   *string
}

// fakeLookup serves recorded pages keyed by the LookupAttribute value, and
// records every call so a test can assert which streams ran.
type fakeLookup struct {
	mu            sync.Mutex
	pagesByAttr   map[string][]fakePage
	calls         []recordedCall
	failOnce      map[string]error // attr value -> error to return once (e.g. throttle)
	failTokenOnce map[string]error // NextToken value -> error to return once
}

type recordedCall struct {
	attrVal string
	token   string
}

func (f *fakeLookup) LookupEvents(_ context.Context, in *cloudtrail.LookupEventsInput, _ ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	attr := in.LookupAttributes[0]
	val := aws.ToString(attr.AttributeValue)
	tok := aws.ToString(in.NextToken)
	f.calls = append(f.calls, recordedCall{attrVal: val, token: tok})

	if err := f.failOnce[val]; err != nil {
		delete(f.failOnce, val)
		return nil, err
	}
	if err := f.failTokenOnce[tok]; err != nil {
		delete(f.failTokenOnce, tok)
		return nil, err
	}

	idx := 0
	if tok != "" {
		if _, err := fmt.Sscanf(tok, "p%d", &idx); err != nil {
			idx = 0
		}
	}
	pages := f.pagesByAttr[val]
	if idx >= len(pages) {
		return &cloudtrail.LookupEventsOutput{}, nil
	}
	p := pages[idx]
	return &cloudtrail.LookupEventsOutput{Events: p.events, NextToken: p.next}, nil
}

func (f *fakeLookup) callsFor(val string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c.attrVal == val {
			n++
		}
	}
	return n
}

// --- fixture builders -------------------------------------------------------

func makeEvents(prefix string, n int, newest time.Time) []cttypes.Event {
	evs := make([]cttypes.Event, n)
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("%s-%04d", prefix, i)
		t := newest.Add(-time.Duration(i) * time.Minute)
		rec := fmt.Sprintf(
			`{"eventID":%q,"eventTime":%q,"eventSource":"s3.amazonaws.com","eventName":"PutObject","readOnly":false}`,
			id, t.UTC().Format(time.RFC3339))
		evs[i] = cttypes.Event{
			EventId:         aws.String(id),
			EventTime:       aws.Time(t),
			CloudTrailEvent: aws.String(rec),
		}
	}
	return evs
}

// paginate splits events into pages of pageSize, chaining a NextToken ("p1",
// "p2", ...) between them and leaving the last page's token nil.
func paginate(evs []cttypes.Event) []fakePage {
	const pageSize = 50
	var pages []fakePage
	for start := 0; start < len(evs); start += pageSize {
		end := start + pageSize
		if end > len(evs) {
			end = len(evs)
		}
		var next *string
		if end < len(evs) {
			next = aws.String(fmt.Sprintf("p%d", len(pages)+1))
		}
		pages = append(pages, fakePage{events: evs[start:end], next: next})
	}
	if len(pages) == 0 {
		pages = []fakePage{{}}
	}
	return pages
}

// eventID extracts the id from an emitted raw record via the real decoder, so
// the test also proves the emitted bytes feed the ingest path.
func eventID(t *testing.T, raw []byte) string {
	t.Helper()
	rec, err := ct.Parse(raw)
	if err != nil {
		t.Fatalf("emitted record does not decode: %v\n%s", err, raw)
	}
	return rec.EventID
}

func testConfig(clock *fakeClock, regions ...string) Config {
	return Config{
		Account: testAccount,
		Regions: regions,
		Days:    90,
		TPS:     1.8,
		now:     clock.now,
		sleep:   clock.sleep,
	}
}

// streamsPerRegion is the management stream plus one per STS session event.
var streamsPerRegion = 1 + len(stsSessionEvents)

// --- tests ------------------------------------------------------------------

func TestRegionsAlwaysIncludeUSEast1(t *testing.T) {
	b := New(Config{Regions: []string{"eu-west-1", "us-east-1"}}, nil, nil)
	got := b.regions()
	if len(got) != 2 || got[0] != "us-east-1" || got[1] != "eu-west-1" {
		t.Fatalf("regions() = %v, want [us-east-1 eu-west-1]", got)
	}

	b2 := New(Config{}, nil, nil)
	if got := b2.regions(); len(got) != 1 || got[0] != "us-east-1" {
		t.Fatalf("empty regions() = %v, want [us-east-1]", got)
	}
}

func TestBackfillEmitsManagementAndSTS(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	fake := &fakeLookup{pagesByAttr: map[string][]fakePage{
		"false":      paginate(makeEvents("mgmt", 120, clock.t)),
		"AssumeRole": paginate(makeEvents("sts", 30, clock.t)),
	}}

	var mu sync.Mutex
	seen := map[string]int{}
	sink := func(_ context.Context, raw []byte) error {
		id := eventID(t, raw)
		mu.Lock()
		seen[id]++
		mu.Unlock()
		return nil
	}

	b := New(testConfig(clock), func(string) Lookup { return fake }, sink)
	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	// us-east-1 only: 120 management + 30 AssumeRole = 150 unique, none duplicated.
	if len(seen) != 150 {
		t.Fatalf("unique events = %d, want 150", len(seen))
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("event %s emitted %d times, want 1", id, n)
		}
	}

	// The management stream and a session stream both ran; crucially the STS
	// streams filter by EventName, never EventSource=sts.amazonaws.com.
	if fake.callsFor("false") == 0 {
		t.Error("management stream (ReadOnly=false) never called")
	}
	if fake.callsFor("AssumeRole") == 0 {
		t.Error("AssumeRole session stream never called")
	}
	if n := fake.callsFor("sts.amazonaws.com"); n != 0 {
		t.Errorf("EventSource=sts.amazonaws.com was queried %d times; it must not be (GetCallerIdentity flood)", n)
	}

	// One coverage scope per stream: management + one per session event.
	cov := b.Stats().Coverage()
	if len(cov) != streamsPerRegion {
		t.Fatalf("coverage scopes = %d, want %d: %v", len(cov), streamsPerRegion, cov)
	}
	for _, c := range cov {
		if !c.Complete {
			t.Errorf("scope %s not marked complete", c.Scope)
		}
	}
}

// TestResumeAfterKillNoGapsNoDupes proves the acceptance criterion: a run that
// dies mid-stream, then reruns, loses no events and stores no duplicates —
// using only the window + event-id dedupe (no cursor), as pipe mode does.
func TestResumeAfterKillNoGapsNoDupes(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	full := makeEvents("mgmt", 230, clock.t)
	pages := map[string][]fakePage{"false": paginate(full)}

	// store models the idempotent downstream (ADR-0005: keyed by event id, a
	// re-commit is a no-op). commits counts every attempt, so the test can show
	// the resume re-emitted overlapping events and the store still deduped them.
	store := map[string]bool{}
	var commits int
	var storeMu sync.Mutex
	commit := func(id string) {
		storeMu.Lock()
		store[id] = true
		commits++
		storeMu.Unlock()
	}

	// Run 1: the sink "dies" after 80 events (simulated process kill).
	killErr := fmt.Errorf("process killed")
	var count int
	sink1 := func(_ context.Context, raw []byte) error {
		id := eventID(t, raw)
		count++
		if count > 80 {
			return killErr
		}
		commit(id)
		return nil
	}
	b1 := New(testConfig(clock), func(string) Lookup { return &fakeLookup{pagesByAttr: pages} }, sink1)
	if err := b1.Run(context.Background()); err == nil {
		t.Fatal("run 1 expected to fail from the simulated kill")
	}

	// Run 2: fresh backfiller, same window, commits everything it sees.
	sink2 := func(_ context.Context, raw []byte) error {
		commit(eventID(t, raw))
		return nil
	}
	b2 := New(testConfig(clock), func(string) Lookup { return &fakeLookup{pagesByAttr: pages} }, sink2)
	if err := b2.Run(context.Background()); err != nil {
		t.Fatalf("run 2: %v", err)
	}

	// No gaps: every event is present after the resume.
	if len(store) != len(full) {
		t.Fatalf("stored %d unique events, want %d (gap)", len(store), len(full))
	}
	for _, ev := range full {
		if id := aws.ToString(ev.EventId); !store[id] {
			t.Fatalf("event %s missing after resume (gap)", id)
		}
	}
	// The resume genuinely re-emitted overlapping events (run 1's first 80 plus
	// run 2's full replay), and the idempotent store deduped them to exactly the
	// unique set — the "no duplicates" guarantee without a cursor.
	if commits <= len(full) {
		t.Fatalf("commits = %d, expected overlap above %d events", commits, len(full))
	}
}

// TestFirst500WithinTwoMinutes proves the latency acceptance criterion using
// the injectable clock: the 500 newest events of a single region's management
// stream are emitted within 2 minutes of simulated time.
func TestFirst500WithinTwoMinutes(t *testing.T) {
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: start}
	fake := &fakeLookup{pagesByAttr: map[string][]fakePage{
		"false": paginate(makeEvents("mgmt", 2000, clock.t)),
	}}

	var elapsed500 time.Duration
	var count int
	var mu sync.Mutex
	sink := func(_ context.Context, _ []byte) error {
		mu.Lock()
		count++
		if count == 500 {
			elapsed500 = clock.now().Sub(start)
		}
		mu.Unlock()
		return nil
	}

	b := New(testConfig(clock), func(string) Lookup { return fake }, sink)
	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if count < 500 {
		t.Fatalf("emitted only %d events", count)
	}
	if elapsed500 > 2*time.Minute {
		t.Fatalf("first 500 events took %s of simulated time, want <= 2m", elapsed500)
	}
}

// TestParallelRegions runs several regions at once; each emits the same fixture,
// so the unique set is one region's worth and the total is one per region. Run
// under -race it also guards the shared Sink and Stats.
func TestParallelRegions(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	fake := &fakeLookup{pagesByAttr: map[string][]fakePage{
		"false": paginate(makeEvents("mgmt", 20, clock.t)),
	}}
	var mu sync.Mutex
	seen := map[string]int{}
	sink := func(_ context.Context, raw []byte) error {
		id := eventID(t, raw)
		mu.Lock()
		seen[id]++
		mu.Unlock()
		return nil
	}
	// us-east-1 is always added, so this is three regions.
	b := New(testConfig(clock, "eu-west-1", "ap-south-1"), func(string) Lookup { return fake }, sink)
	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(seen) != 20 {
		t.Fatalf("unique events = %d, want 20", len(seen))
	}
	total := 0
	for _, n := range seen {
		total += n
	}
	if total != 60 {
		t.Fatalf("total emissions = %d, want 60 (3 regions x 20)", total)
	}
}

// TestExpiredTokenRecovery: when a NextToken ages out mid-walk, the stream
// restarts from the oldest event seen and still delivers every event.
func TestExpiredTokenRecovery(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	full := makeEvents("mgmt", 150, clock.t) // three pages
	fake := &fakeLookup{
		pagesByAttr:   map[string][]fakePage{"false": paginate(full)},
		failTokenOnce: map[string]error{"p1": &cttypes.InvalidNextTokenException{Message: aws.String("expired")}},
	}
	var mu sync.Mutex
	seen := map[string]bool{}
	sink := func(_ context.Context, raw []byte) error {
		mu.Lock()
		seen[eventID(t, raw)] = true
		mu.Unlock()
		return nil
	}
	b := New(testConfig(clock), func(string) Lookup { return fake }, sink)
	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(seen) != len(full) {
		t.Fatalf("saw %d unique events, want %d (gap after token expiry)", len(seen), len(full))
	}
	if got := b.Stats().Resumes.Load(); got < 1 {
		t.Fatalf("resumes = %d, want >= 1", got)
	}
}

func TestWriteTelemetry(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	start := clock.t
	fake := &fakeLookup{pagesByAttr: map[string][]fakePage{
		"false":      paginate(makeEvents("mgmt", 60, clock.t)),
		"AssumeRole": paginate(makeEvents("sts", 10, clock.t)),
	}}
	b := New(testConfig(clock), func(string) Lookup { return fake }, func(context.Context, []byte) error { return nil })
	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	var buf bytes.Buffer
	if err := b.Stats().WriteTelemetry(&buf, start, clock.now); err != nil {
		t.Fatalf("WriteTelemetry: %v", err)
	}
	var rec struct {
		Op            string          `json:"op"`
		Pages         int64           `json:"pages"`
		Events        int64           `json:"events"`
		MissingRecord int64           `json:"events_missing_record"`
		Retries       *int64          `json:"retries"`
		Coverage      []Coverage      `json:"coverage"`
		Regions       []RegionSummary `json:"regions"`
	}
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatalf("telemetry is not valid JSON: %v\n%s", err, buf.String())
	}
	if rec.Op != "backfill" || rec.Events != 70 || rec.Pages == 0 {
		t.Fatalf("telemetry = %+v, want op=backfill events=70 pages>0", rec)
	}
	if len(rec.Coverage) != streamsPerRegion {
		t.Fatalf("coverage scopes = %d, want %d", len(rec.Coverage), streamsPerRegion)
	}
	if rec.Retries == nil || len(rec.Regions) != 1 || rec.Regions[0].Region != "us-east-1" ||
		rec.Regions[0].Events != 70 || rec.Regions[0].Pages != rec.Pages {
		t.Fatalf("per-region telemetry = %+v (retries %v), want one us-east-1 entry with every page and event", rec.Regions, rec.Retries)
	}
	if _, ok := b.Stats().Snapshot()["regions"].([]RegionSummary); !ok {
		t.Fatal("Snapshot has no per-region counters")
	}
}

func TestSkipsAndSinkError(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	// A page with one event that has no CloudTrailEvent body: it must be skipped
	// and counted.
	withNil := []cttypes.Event{
		{EventId: aws.String("ok"), EventTime: aws.Time(clock.t), CloudTrailEvent: aws.String(
			`{"eventID":"ok","eventTime":"2026-06-01T00:00:00Z","eventSource":"s3.amazonaws.com","eventName":"PutObject"}`)},
		{EventId: aws.String("nobody"), EventTime: aws.Time(clock.t)}, // nil CloudTrailEvent
	}
	fake := &fakeLookup{pagesByAttr: map[string][]fakePage{"false": {{events: withNil}}}}
	var got int
	b := New(testConfig(clock), func(string) Lookup { return fake }, func(context.Context, []byte) error { got++; return nil })
	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got != 1 {
		t.Fatalf("emitted %d events, want 1 (the nil-body event skipped)", got)
	}
	if n := b.Stats().MissingRecord.Load(); n != 1 {
		t.Fatalf("missing-record counter = %d, want 1", n)
	}

	// A sink error stops the run and is returned.
	sinkErr := fmt.Errorf("downstream closed")
	fake2 := &fakeLookup{pagesByAttr: map[string][]fakePage{"false": {{events: withNil[:1]}}}}
	b2 := New(testConfig(clock), func(string) Lookup { return fake2 }, func(context.Context, []byte) error { return sinkErr })
	if err := b2.Run(context.Background()); !errors.Is(err, sinkErr) {
		t.Fatalf("Run error = %v, want it to wrap the sink error", err)
	}
}

func TestIsThrottle(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"typed", &cttypes.ThrottlingException{Message: aws.String("x")}, true},
		{"coded throttling", apiErr{"ThrottlingException"}, true},
		{"coded too many", apiErr{"TooManyRequestsException"}, true},
		{"coded other", apiErr{"AccessDenied"}, false},
		{"plain", fmt.Errorf("boom"), false},
		{"nil", nil, false},
	}
	for _, c := range cases {
		if got := isThrottle(c.err); got != c.want {
			t.Errorf("isThrottle(%s) = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestIsExpiredToken(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"typed", &cttypes.InvalidNextTokenException{Message: aws.String("x")}, true},
		{"coded", apiErr{"InvalidNextTokenException"}, true},
		{"other", apiErr{"AccessDenied"}, false},
		{"nil", nil, false},
	}
	for _, c := range cases {
		if got := isExpiredToken(c.err); got != c.want {
			t.Errorf("isExpiredToken(%s) = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestLimiterAndBackoffHelpers(t *testing.T) {
	// newLimiter clamps a sub-1 burst and accepts nil clock/sleep (real ones).
	l := newLimiter(10, 0, nil, nil)
	if l.burst != 1 {
		t.Fatalf("burst = %v, want clamped to 1", l.burst)
	}
	if err := l.wait(context.Background()); err != nil {
		t.Fatalf("wait with real clock: %v", err)
	}
	// nextBackoff doubles then caps.
	if got := nextBackoff(minBackoff); got != 2*minBackoff {
		t.Fatalf("nextBackoff(min) = %v, want %v", got, 2*minBackoff)
	}
	if got := nextBackoff(maxBackoff); got != maxBackoff {
		t.Fatalf("nextBackoff(max) = %v, want capped %v", got, maxBackoff)
	}
}

func TestSleepCtx(t *testing.T) {
	if err := sleepCtx(context.Background(), time.Millisecond); err != nil {
		t.Fatalf("short sleep: %v", err)
	}
	if err := sleepCtx(context.Background(), 0); err != nil {
		t.Fatalf("zero sleep on live ctx: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepCtx(ctx, time.Hour); err == nil {
		t.Fatal("cancelled ctx should return an error")
	}
}

type apiErr struct{ code string }

func (e apiErr) Error() string     { return e.code }
func (e apiErr) ErrorCode() string { return e.code }

func TestThrottleIsRetried(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	fake := &fakeLookup{
		pagesByAttr: map[string][]fakePage{"false": paginate(makeEvents("mgmt", 10, clock.t))},
		failOnce:    map[string]error{"false": &cttypes.ThrottlingException{Message: aws.String("slow down")}},
	}

	var count int
	sink := func(_ context.Context, _ []byte) error { count++; return nil }
	b := New(testConfig(clock), func(string) Lookup { return fake }, sink)
	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Run after a single throttle should succeed: %v", err)
	}
	if count != 10 {
		t.Fatalf("emitted %d events after throttle+retry, want 10", count)
	}
	if got := b.Stats().Throttles.Load(); got != 1 {
		t.Fatalf("throttle counter = %d, want 1", got)
	}
}
