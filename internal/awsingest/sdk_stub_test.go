package awsingest

// These tests drive the backfill through the real AWS SDK clients
// (AssumeRoleClients) against an httptest server that speaks the STS query
// protocol and CloudTrail's JSON 1.1 protocol with recorded-shape, synthetic
// LookupEvents pages. They prove the wire path the fake Lookup cannot: the role
// is assumed with the external ID, every CloudTrail call is signed with the
// assumed credentials, a throttle on the wire is classified and retried by the
// Backfiller (not silently by the SDK), and the per-region rate limit holds on
// real requests. No real AWS endpoint is contacted; time is a fake clock.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	ct "github.com/LuD1161/SimpleChange/internal/cloudtrail"
)

const (
	stubRoleArn     = "arn:aws:iam::111111111111:role/SimpleChangeReadOnly"
	stubExternalID  = "stub-external-id-0001"
	stubAssumedKey  = "ASIASTUBASSUMED00001"
	stubCallerKey   = "AKIASTUBCALLER000001"
	stubThrottleMsg = "Rate exceeded"
)

// stubEvent is one synthetic CloudTrail event the stub can serve.
type stubEvent struct {
	id   string
	t    time.Time
	name string // eventName; "PutObject" for management writes
}

// stubCall is one LookupEvents request as the stub saw it.
type stubCall struct {
	region, attrKey, attrVal, token string
	start, end                      time.Time
	at                              time.Time // fake-clock time the request arrived
	accessKey                       string    // from the SigV4 Authorization header
	outcome                         string    // "ok", "throttle", "unavailable"
}

// ctStub serves STS AssumeRole and CloudTrail LookupEvents.
type ctStub struct {
	clock *fakeClock

	mu   sync.Mutex
	data map[string][]stubEvent // region|attrValue -> events, newest first
	// throttle and unavailable map region|attrValue|token to how many
	// ThrottlingException (400) or 503 responses to return before serving.
	throttle    map[string]int
	unavailable map[string]int
	calls       []stubCall
	assumes     []url.Values
	// beforeLookup, when set, runs before each LookupEvents is answered, with
	// the number of LookupEvents requests seen so far (this one included).
	beforeLookup func(n int)
}

func newCTStub(clock *fakeClock) *ctStub {
	return &ctStub{clock: clock, data: map[string][]stubEvent{}, throttle: map[string]int{}, unavailable: map[string]int{}}
}

// add registers n events for region|attrVal, one minute apart, newest first.
func (s *ctStub) add(region, attrVal, prefix, name string, n int, newest time.Time) []stubEvent {
	evs := make([]stubEvent, n)
	for i := range evs {
		evs[i] = stubEvent{id: fmt.Sprintf("%s-%s-%04d", region, prefix, i), t: newest.Add(-time.Duration(i) * time.Minute), name: name}
	}
	k := region + "|" + attrVal
	s.data[k] = append(s.data[k], evs...)
	sort.SliceStable(s.data[k], func(i, j int) bool { return s.data[k][i].t.After(s.data[k][j].t) })
	return evs
}

func (s *ctStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// awsJson1_1: the operation travels in X-Amz-Target as <service>.<operation>.
	if strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".LookupEvents") {
		s.lookup(w, r, body)
		return
	}
	form, err := url.ParseQuery(string(body))
	if err != nil || form.Get("Action") != "AssumeRole" {
		http.Error(w, "unexpected request", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	s.assumes = append(s.assumes, form)
	s.mu.Unlock()
	// The credentials cache checks expiry on the real clock.
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	w.Header().Set("Content-Type", "text/xml")
	_, _ = fmt.Fprintf(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleResult>
    <Credentials>
      <AccessKeyId>%s</AccessKeyId>
      <SecretAccessKey>stub-assumed-secret</SecretAccessKey>
      <SessionToken>stub-session-token</SessionToken>
      <Expiration>%s</Expiration>
    </Credentials>
    <AssumedRoleUser>
      <AssumedRoleId>AROASTUBROLE00000001:%s</AssumedRoleId>
      <Arn>arn:aws:sts::111111111111:assumed-role/SimpleChangeReadOnly/%s</Arn>
    </AssumedRoleUser>
  </AssumeRoleResult>
  <ResponseMetadata><RequestId>00000000-0000-4000-8000-000000000001</RequestId></ResponseMetadata>
</AssumeRoleResponse>`, stubAssumedKey, exp, SessionName, SessionName)
}

// sigv4 returns the access key and region from a SigV4 Authorization header:
// "... Credential=<key>/<date>/<region>/<service>/aws4_request, ...".
func sigv4(h string) (key, region string) {
	i := strings.Index(h, "Credential=")
	if i < 0 {
		return "", ""
	}
	cred := h[i+len("Credential="):]
	if j := strings.IndexByte(cred, ','); j >= 0 {
		cred = cred[:j]
	}
	parts := strings.Split(cred, "/")
	if len(parts) < 3 {
		return "", ""
	}
	return parts[0], parts[2]
}

func epoch(f float64) time.Time {
	sec, frac := math.Modf(f)
	return time.Unix(int64(sec), int64(math.Round(frac*1e9))).UTC()
}

func (s *ctStub) lookup(w http.ResponseWriter, r *http.Request, body []byte) {
	var in struct {
		StartTime        float64
		EndTime          float64
		LookupAttributes []struct{ AttributeKey, AttributeValue string }
		MaxResults       int
		NextToken        string
	}
	if err := json.Unmarshal(body, &in); err != nil || len(in.LookupAttributes) != 1 {
		http.Error(w, "bad LookupEvents body", http.StatusBadRequest)
		return
	}
	key, region := sigv4(r.Header.Get("Authorization"))
	call := stubCall{
		region: region, attrKey: in.LookupAttributes[0].AttributeKey, attrVal: in.LookupAttributes[0].AttributeValue,
		token: in.NextToken, start: epoch(in.StartTime), end: epoch(in.EndTime), at: s.clock.now(), accessKey: key,
	}

	s.mu.Lock()
	n := len(s.calls) + 1
	hook := s.beforeLookup
	s.mu.Unlock()
	if hook != nil {
		hook(n)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	fk := region + "|" + call.attrVal + "|" + call.token
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	if s.throttle[fk] > 0 {
		s.throttle[fk]--
		call.outcome = "throttle"
		s.calls = append(s.calls, call)
		w.Header().Set("X-Amzn-ErrorType", "ThrottlingException")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = fmt.Fprintf(w, `{"__type":"ThrottlingException","message":%q}`, stubThrottleMsg)
		return
	}
	if s.unavailable[fk] > 0 {
		s.unavailable[fk]--
		call.outcome = "unavailable"
		s.calls = append(s.calls, call)
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprint(w, `{"__type":"ServiceUnavailableException","message":"try again"}`)
		return
	}
	call.outcome = "ok"
	s.calls = append(s.calls, call)

	var window []stubEvent
	for _, e := range s.data[region+"|"+call.attrVal] {
		if !e.t.Before(call.start) && !e.t.After(call.end) {
			window = append(window, e)
		}
	}
	off := 0
	if call.token != "" {
		if _, err := fmt.Sscanf(call.token, "tok:%d", &off); err != nil {
			http.Error(w, "bad token", http.StatusBadRequest)
			return
		}
	}
	size := in.MaxResults
	if size <= 0 {
		size = 50
	}
	end := min(off+size, len(window))
	type outEvent struct {
		EventId, EventName, EventSource, ReadOnly, Username, CloudTrailEvent string
		EventTime                                                            float64
	}
	out := struct {
		Events    []outEvent
		NextToken *string `json:",omitempty"`
	}{Events: []outEvent{}}
	for _, e := range window[off:end] {
		src, ro := "s3.amazonaws.com", "false"
		if e.name != "PutObject" {
			src, ro = "sts.amazonaws.com", "true"
		}
		rec := fmt.Sprintf(`{"eventVersion":"1.09","eventID":%q,"eventTime":%q,"eventSource":%q,"eventName":%q,"awsRegion":%q,"recipientAccountId":"111111111111","readOnly":%s,"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/Deployer/dev@example.com","accountId":"111111111111"}}`,
			e.id, e.t.Format(time.RFC3339), src, e.name, region, ro)
		out.Events = append(out.Events, outEvent{
			EventId: e.id, EventName: e.name, EventSource: src, ReadOnly: ro, Username: "dev@example.com",
			CloudTrailEvent: rec, EventTime: float64(e.t.Unix()),
		})
	}
	if end < len(window) {
		tok := fmt.Sprintf("tok:%d", end)
		out.NextToken = &tok
	}
	_ = json.NewEncoder(w).Encode(out)
}

func (s *ctStub) snapshot() ([]stubCall, []url.Values) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]stubCall(nil), s.calls...), append([]url.Values(nil), s.assumes...)
}

// stubAPI starts the stub and returns the real per-region client factory
// pointed at it, built exactly as the CLI builds it.
func stubAPI(t *testing.T, stub *ctStub) func(string) Lookup {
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
	for _, evs := range [][]stubEvent{
		stub.add("us-east-1", "false", "mgmt", "PutObject", 120, now.Add(-time.Minute)),
		stub.add("eu-west-1", "false", "mgmt", "PutObject", 60, now.Add(-time.Hour)),
		stub.add("us-east-1", "AssumeRole", "sts", "AssumeRole", 5, now.Add(-2*time.Minute)),
	} {
		for _, e := range evs {
			want[e.id] = true
		}
	}
	// Older than the 90-day window: must never be emitted.
	stub.add("us-east-1", "false", "ancient", "PutObject", 3, now.AddDate(0, 0, -91))

	var got collector
	b := New(testConfig(clock, "eu-west-1"), stubAPI(t, stub), got.sink)
	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	calls, assumes := stub.snapshot()

	// One AssumeRole for the whole run (cached credentials), with the external ID.
	if len(assumes) != 1 {
		t.Fatalf("AssumeRole calls = %d, want 1 (credentials shared across regions)", len(assumes))
	}
	a := assumes[0]
	if a.Get("RoleArn") != stubRoleArn || a.Get("ExternalId") != stubExternalID || a.Get("RoleSessionName") != SessionName {
		t.Fatalf("AssumeRole params = %v", a)
	}

	first := map[string]stubCall{}
	for _, c := range calls {
		if c.accessKey != stubAssumedKey {
			t.Fatalf("LookupEvents signed with %q, want the assumed role's key", c.accessKey)
		}
		if c.attrVal == "false" && c.attrKey != string(cttypes.LookupAttributeKeyReadOnly) {
			t.Fatalf("management stream filtered by %s, want ReadOnly", c.attrKey)
		}
		k := c.region + "|" + c.attrVal
		if _, ok := first[k]; !ok {
			first[k] = c
		}
	}
	for k, c := range first {
		if !c.end.Equal(now) || !c.start.Equal(now.AddDate(0, 0, -90)) {
			t.Fatalf("%s first window = [%s, %s], want [now-90d, now]", k, c.start, c.end)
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
	stub.add("us-east-1", "false", "mgmt", "PutObject", 120, clock.t)
	// The second management page is throttled three times, then fails once
	// with a 503, then succeeds.
	stub.throttle["us-east-1|false|tok:50"] = 3
	stub.unavailable["us-east-1|false|tok:50"] = 1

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

	calls, _ := stub.snapshot()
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
		gap := calls[i].at.Sub(calls[i-1].at)
		if gap < minGap-time.Millisecond {
			t.Fatalf("requests %d and %d only %s apart, limit is %s", i-1, i, gap, minGap)
		}
		if calls[i-1].outcome != "ok" {
			if gap < backoff {
				t.Fatalf("retry after %s waited %s, want >= %s", calls[i-1].outcome, gap, backoff)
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
	stub.add("us-east-1", "false", "mgmt", "PutObject", 10, clock.t)
	stub.throttle["us-east-1|false|"] = 1000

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
	for _, evs := range [][]stubEvent{
		stub.add("us-east-1", "false", "mgmt", "PutObject", 160, clock.t.Add(-time.Minute)),
		stub.add("us-east-1", "AssumeRole", "sts", "AssumeRole", 70, clock.t.Add(-30*time.Second)),
	} {
		for _, e := range evs {
			want[e.id] = true
		}
	}
	api := stubAPI(t, stub)
	store := newMemStore()
	mgmtScope := testAccount + "/us-east-1/" + classManagement

	// Run 1 is killed while its third LookupEvents request is in flight: two
	// management pages are committed, the third never is.
	ctx, kill := context.WithCancel(context.Background())
	stub.beforeLookup = func(n int) {
		if n == 3 {
			kill()
		}
	}
	err := NewStore(testConfig(clock), api, store).Run(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("killed run error = %v, want context.Canceled", err)
	}
	stub.beforeLookup = nil
	cur, ok := store.cursors[mgmtScope]
	if !ok || cur.done || len(store.rows) != 100 {
		t.Fatalf("after kill: cursor %+v (saved %v), %d rows; want 2 pages (100 rows) and an open cursor", cur, ok, len(store.rows))
	}
	before, _ := stub.snapshot()

	// Run 2 resumes the management stream from its cursor and finishes.
	b2 := NewStore(testConfig(clock), api, store)
	if err := b2.Run(context.Background()); err != nil {
		t.Fatalf("resumed run: %v", err)
	}
	if b2.Stats().StoreResumed.Load() != 1 {
		t.Fatalf("streams resumed = %d, want 1", b2.Stats().StoreResumed.Load())
	}
	after, _ := stub.snapshot()
	for _, c := range after[len(before):] {
		if c.attrVal == "false" {
			if !c.end.Equal(cur.oldest) || c.token != "" {
				t.Fatalf("resume request window end %s token %q, want the cursor %s and no token", c.end, c.token, cur.oldest)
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
	final, _ := stub.snapshot()
	if len(final) != len(after) || len(store.rows) != rowsBefore || store.pages != pagesBefore {
		t.Fatalf("rerun of a finished backfill fetched %d requests and wrote %d pages; want none", len(final)-len(after), store.pages-pagesBefore)
	}
	if b3.Stats().StoreSkipped.Load() != int64(streamsPerRegion) {
		t.Fatalf("streams skipped = %d, want %d", b3.Stats().StoreSkipped.Load(), streamsPerRegion)
	}
}
