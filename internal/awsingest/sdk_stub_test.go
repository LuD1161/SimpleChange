package awsingest

// These tests drive the backfill through the real AWS SDK clients
// (AssumeRoleClients) against the shared AWS stub (internal/awsstub), which
// speaks the STS query protocol and CloudTrail's JSON 1.1 protocol with
// recorded-shape, synthetic LookupEvents pages. They prove the wire path the
// fake Lookup cannot: the role is assumed with the external ID, every
// CloudTrail call is signed with the assumed credentials, a throttle on the
// wire is classified and retried by the Backfiller (not silently by the SDK),
// and the per-region rate limit holds on real requests. No real AWS endpoint
// is contacted; time is a fake clock.

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/LuD1161/SimpleChange/internal/awsstub"
	ct "github.com/LuD1161/SimpleChange/internal/cloudtrail"
)

const (
	stubRoleArn    = "arn:aws:iam::111111111111:role/SimpleChangeReadOnly"
	stubExternalID = "stub-external-id-0001"
	stubCallerKey  = "AKIASTUBCALLER000001"
)

func newCTStub(clock *fakeClock) *awsstub.Server {
	s := awsstub.New()
	s.Now = clock.now
	return s
}

// addEvents registers n synthetic events in region, one minute apart, newest
// first, and returns their ids. name "PutObject" is a management write (the
// ReadOnly=false stream); any other name is a read-only STS call (its
// EventName stream).
func addEvents(s *awsstub.Server, region, prefix, name string, n int, newest time.Time) []string {
	ids := make([]string, n)
	for i := range ids {
		ids[i] = fmt.Sprintf("%s-%s-%04d", region, prefix, i)
		s.Add(awsstub.Synthetic(ids[i], region, name, newest.Add(-time.Duration(i)*time.Minute)))
	}
	return ids
}

// stubAPI starts the stub and returns the real per-region client factory
// pointed at it, built exactly as the CLI builds it.
func stubAPI(t *testing.T, stub *awsstub.Server) func(string) Lookup {
	t.Helper()
	srv := httptest.NewServer(stub)
	t.Cleanup(srv.Close)
	base := aws.Config{
		Region:       "us-east-1",
		Credentials:  credentials.NewStaticCredentialsProvider(stubCallerKey, "stub-caller-secret", ""),
		BaseEndpoint: aws.String(srv.URL),
		HTTPClient:   srv.Client(),
	}
	return AssumeRoleClients(base, stubRoleArn, stubExternalID)
}

// collector is a concurrency-safe Sink that keeps the decoded records.
type collector struct {
	mu   sync.Mutex
	recs []*ct.Record
}

func (c *collector) sink(_ context.Context, raw []byte) error {
	rec, err := ct.Parse(raw)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.recs = append(c.recs, rec)
	c.mu.Unlock()
	return nil
}

func TestSDKAssumesRoleAndWalksNewestFirst(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	now := clock.t
	stub := newCTStub(clock)
	want := map[string]bool{}
	for _, evs := range [][]string{
		addEvents(stub, "us-east-1", "mgmt", "PutObject", 120, now.Add(-time.Minute)),
		addEvents(stub, "eu-west-1", "mgmt", "PutObject", 60, now.Add(-time.Hour)),
		addEvents(stub, "us-east-1", "sts", "AssumeRole", 5, now.Add(-2*time.Minute)),
	} {
		for _, e := range evs {
			want[e] = true
		}
	}
	// Older than the 90-day window: must never be emitted.
	addEvents(stub, "us-east-1", "ancient", "PutObject", 3, now.AddDate(0, 0, -91))

	var got collector
	b := New(testConfig(clock, "eu-west-1"), stubAPI(t, stub), got.sink)
	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	calls, assumes := stub.Calls(), stub.Assumes()

	// One AssumeRole for the whole run (cached credentials), with the external ID.
	if len(assumes) != 1 {
		t.Fatalf("AssumeRole calls = %d, want 1 (credentials shared across regions)", len(assumes))
	}
	a := assumes[0]
	if a.Get("RoleArn") != stubRoleArn || a.Get("ExternalId") != stubExternalID || a.Get("RoleSessionName") != SessionName {
		t.Fatalf("AssumeRole params = %v", a)
	}

	first := map[string]awsstub.Call{}
	for _, c := range calls {
		if c.AccessKey != awsstub.DefaultAssumedKey {
			t.Fatalf("LookupEvents signed with %q, want the assumed role's key", c.AccessKey)
		}
		if c.AttrVal == "false" && c.AttrKey != string(cttypes.LookupAttributeKeyReadOnly) {
			t.Fatalf("management stream filtered by %s, want ReadOnly", c.AttrKey)
		}
		k := c.Region + "|" + c.AttrVal
		if _, ok := first[k]; !ok {
			first[k] = c
		}
	}
	for k, c := range first {
		if !c.End.Equal(now) || !c.Start.Equal(now.AddDate(0, 0, -90)) {
			t.Fatalf("%s first window = [%s, %s], want [now-90d, now]", k, c.Start, c.End)
		}
	}
	if len(first) != 2*streamsPerRegion {
		t.Fatalf("streams queried = %d, want %d (two regions)", len(first), 2*streamsPerRegion)
	}

	// Every in-window event exactly once; each region's stream newest first.
	seen := map[string]bool{}
	last := map[string]time.Time{}
	for _, r := range got.recs {
		if seen[r.EventID] {
			t.Fatalf("duplicate %s", r.EventID)
		}
		seen[r.EventID] = true
		if !want[r.EventID] {
			t.Fatalf("emitted %s, outside the window or unknown", r.EventID)
		}
		k := r.AWSRegion + "|" + r.EventName
		if prev, ok := last[k]; ok && !r.EventTime.Before(prev) {
			t.Fatalf("%s: %s at %s not older than previous %s", k, r.EventID, r.EventTime, prev)
		}
		last[k] = r.EventTime
	}
	if len(seen) != len(want) {
		t.Fatalf("emitted %d events, want %d", len(seen), len(want))
	}

	regions := b.Stats().Regions()
	if len(regions) != 2 {
		t.Fatalf("region telemetry = %+v", regions)
	}
	byRegion := map[string]RegionSummary{}
	for _, r := range regions {
		byRegion[r.Region] = r
		if r.Account != testAccount || r.DurationSec <= 0 {
			t.Fatalf("region summary %+v: want account %s and a positive duration", r, testAccount)
		}
	}
	// us-east-1: 3 management pages + 1 AssumeRole page + 4 empty STS pages.
	if r := byRegion["us-east-1"]; r.Events != 125 || r.Pages != int64(3+streamsPerRegion-1) {
		t.Fatalf("us-east-1 = %+v, want 125 events, %d pages", r, 3+streamsPerRegion-1)
	}
	if r := byRegion["eu-west-1"]; r.Events != 60 || r.Pages != int64(2+streamsPerRegion-1) {
		t.Fatalf("eu-west-1 = %+v, want 60 events, %d pages", r, 2+streamsPerRegion-1)
	}
}

func TestSDKThrottlingBackoffAndRateLimit(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	stub := newCTStub(clock)
	addEvents(stub, "us-east-1", "mgmt", "PutObject", 120, clock.t)
	// The second management page is throttled three times, then fails once
	// with a 503, then succeeds.
	stub.Throttle(awsstub.Key("us-east-1", "false", "tok:50"), 3)
	stub.Unavailable(awsstub.Key("us-east-1", "false", "tok:50"), 1)

	var got collector
	cfg := testConfig(clock)
	b := New(cfg, stubAPI(t, stub), got.sink)
	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(got.recs) != 120 {
		t.Fatalf("emitted %d, want 120", len(got.recs))
	}
	st := b.Stats()
	if st.Throttles.Load() != 3 || st.Retries.Load() != 4 {
		t.Fatalf("throttles = %d retries = %d, want 3 and 4", st.Throttles.Load(), st.Retries.Load())
	}
	r := st.Regions()[0]
	if r.Throttles != 3 || r.Retries != 4 || r.Pages != int64(3+streamsPerRegion-1) {
		t.Fatalf("region telemetry = %+v", r)
	}

	calls := stub.Calls()
	// The SDK did not retry on its own: one HTTP request per page plus one per
	// counted retry.
	if want := int(r.Pages + r.Retries); len(calls) != want {
		t.Fatalf("HTTP requests = %d, want %d (pages + retries)", len(calls), want)
	}
	// Rate limit: no two requests in the region closer than 1/TPS on the clock,
	// and each retry waited at least its backoff (200ms, 400ms, 800ms, 1.6s).
	minGap := time.Duration(float64(time.Second) / cfg.TPS)
	backoff := minBackoff
	for i := 1; i < len(calls); i++ {
		gap := calls[i].At.Sub(calls[i-1].At)
		if gap < minGap-time.Millisecond {
			t.Fatalf("requests %d and %d only %s apart, limit is %s", i-1, i, gap, minGap)
		}
		if calls[i-1].Outcome != "ok" {
			if gap < backoff {
				t.Fatalf("retry after %s waited %s, want >= %s", calls[i-1].Outcome, gap, backoff)
			}
			backoff *= 2
		}
	}
	if backoff != 16*minBackoff {
		t.Fatalf("saw %s final backoff, want four retries", backoff)
	}
}

func TestSDKGivesUpAfterMaxRetries(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	stub := newCTStub(clock)
	addEvents(stub, "us-east-1", "mgmt", "PutObject", 10, clock.t)
	stub.Throttle(awsstub.Key("us-east-1", "false", ""), 1000)

	cfg := testConfig(clock)
	cfg.MaxRetries = 3
	b := New(cfg, stubAPI(t, stub), func(context.Context, []byte) error { return nil })
	err := b.Run(context.Background())
	var te *cttypes.ThrottlingException
	if !errors.As(err, &te) || !strings.Contains(err.Error(), "giving up after 3 retries") {
		t.Fatalf("Run error = %v, want a ThrottlingException after 3 retries", err)
	}
	if b.Stats().Throttles.Load() != 4 || b.Stats().Retries.Load() != 3 {
		t.Fatalf("throttles = %d retries = %d, want 4 and 3", b.Stats().Throttles.Load(), b.Stats().Retries.Load())
	}
}

// memStore is a StoreWriter with the real store's semantics: rows are keyed by
// event id (a re-delivery overwrites, never duplicates) and each scope's
// cursor commits with its page.
type memStore struct {
	mu      sync.Mutex
	rows    map[string]bool
	writes  map[string]int // event id -> times written
	cursors map[string]pageRec
	pages   int
}

func newMemStore() *memStore {
	return &memStore{rows: map[string]bool{}, writes: map[string]int{}, cursors: map[string]pageRec{}}
}

func (m *memStore) Resume(_ context.Context, scope string) (time.Time, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.cursors[scope]
	if !ok {
		return time.Time{}, false, nil
	}
	return c.oldest, c.done, nil
}

func (m *memStore) Page(_ context.Context, scope string, raw [][]byte, oldest time.Time, done bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range raw {
		rec, err := ct.Parse(r)
		if err != nil {
			return err
		}
		m.rows[rec.EventID] = true
		m.writes[rec.EventID]++
	}
	m.cursors[scope] = pageRec{oldest: oldest, done: done}
	m.pages++
	return nil
}

func TestSDKResumeAfterInterruptStoreMode(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	stub := newCTStub(clock)
	want := map[string]bool{}
	for _, evs := range [][]string{
		addEvents(stub, "us-east-1", "mgmt", "PutObject", 160, clock.t.Add(-time.Minute)),
		addEvents(stub, "us-east-1", "sts", "AssumeRole", 70, clock.t.Add(-30*time.Second)),
	} {
		for _, e := range evs {
			want[e] = true
		}
	}
	api := stubAPI(t, stub)
	store := newMemStore()
	mgmtScope := testAccount + "/us-east-1/" + classManagement

	// Run 1 is killed while its third LookupEvents request is in flight: two
	// management pages are committed, the third never is.
	ctx, kill := context.WithCancel(context.Background())
	stub.BeforeLookup(func(n int) {
		if n == 3 {
			kill()
		}
	})
	err := NewStore(testConfig(clock), api, store).Run(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("killed run error = %v, want context.Canceled", err)
	}
	stub.BeforeLookup(nil)
	cur, ok := store.cursors[mgmtScope]
	if !ok || cur.done || len(store.rows) != 100 {
		t.Fatalf("after kill: cursor %+v (saved %v), %d rows; want 2 pages (100 rows) and an open cursor", cur, ok, len(store.rows))
	}
	before := stub.Calls()

	// Run 2 resumes the management stream from its cursor and finishes.
	b2 := NewStore(testConfig(clock), api, store)
	if err := b2.Run(context.Background()); err != nil {
		t.Fatalf("resumed run: %v", err)
	}
	if b2.Stats().StoreResumed.Load() != 1 {
		t.Fatalf("streams resumed = %d, want 1", b2.Stats().StoreResumed.Load())
	}
	after := stub.Calls()
	for _, c := range after[len(before):] {
		if c.AttrVal == "false" {
			if !c.End.Equal(cur.oldest) || c.Token != "" {
				t.Fatalf("resume request window end %s token %q, want the cursor %s and no token", c.End, c.Token, cur.oldest)
			}
			break
		}
	}
	// No gaps: every event stored. No duplicates: the store is keyed by event
	// id, and at most the one event at the cursor's own second is re-read.
	if len(store.rows) != len(want) {
		t.Fatalf("stored %d events, want %d", len(store.rows), len(want))
	}
	rewritten := 0
	for id, n := range store.writes {
		if !want[id] {
			t.Fatalf("stored unknown event %s", id)
		}
		if n > 1 {
			rewritten++
		}
	}
	if rewritten > 1 {
		t.Fatalf("%d events re-read on resume, want at most the one at the cursor", rewritten)
	}
	for scope, c := range store.cursors {
		if !c.done {
			t.Fatalf("scope %s not done after the resumed run", scope)
		}
	}

	// Run 3 is an idempotent no-op: every stream is done, nothing is fetched.
	rowsBefore, pagesBefore := len(store.rows), store.pages
	b3 := NewStore(testConfig(clock), api, store)
	if err := b3.Run(context.Background()); err != nil {
		t.Fatalf("rerun: %v", err)
	}
	final := stub.Calls()
	if len(final) != len(after) || len(store.rows) != rowsBefore || store.pages != pagesBefore {
		t.Fatalf("rerun of a finished backfill fetched %d requests and wrote %d pages; want none", len(final)-len(after), store.pages-pagesBefore)
	}
	if b3.Stats().StoreSkipped.Load() != int64(streamsPerRegion) {
		t.Fatalf("streams skipped = %d, want %d", b3.Stats().StoreSkipped.Load(), streamsPerRegion)
	}
}
