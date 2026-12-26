package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/LuD1161/SimpleChange/internal/ingest"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
	"github.com/LuD1161/SimpleChange/internal/unexplained"
)

// Synthetic test tokens; never real credentials.
const (
	tokenA = "test-token-org-a-0000"
	tokenB = "test-token-org-b-0000"
	// orgBFixture is the one fixture loaded into org-b only, so its event id
	// exists in exactly one org.
	orgBFixture = "root_create_access_key"
)

var now = time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)

func mustRules(t testing.TB) *rules.Set {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// loadFixtures ingests fixtures/cloudtrail into a store: every fixture into
// org-a except orgBFixture, which goes into org-b.
func loadFixtures(t testing.TB, rs *rules.Set) *store.Memory {
	t.Helper()
	paths, err := filepath.Glob("../../fixtures/cloudtrail/*.json")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(paths)
	st := store.NewMemory()
	ctx := context.Background()
	for _, org := range []string{"org-a", "org-b"} {
		r := ingest.New(ingest.Options{Store: st, Now: func() time.Time { return now },
			Normalizer: &normalize.Normalizer{Rules: rs, Org: org, Mode: timeline.ModeBackfill}})
		for _, p := range paths {
			if strings.HasSuffix(p, ".expected.json") || (strings.Contains(p, orgBFixture) != (org == "org-b")) {
				continue
			}
			if err := r.File(ctx, p); err != nil {
				t.Fatal(err)
			}
		}
		if err := r.Finish(ctx); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func tokens(t testing.TB) *Tokens {
	t.Helper()
	tk, err := ParseTokens("org-a=" + tokenA + ", org-b=" + tokenB)
	if err != nil {
		t.Fatal(err)
	}
	return tk
}

func newServer(t testing.TB, st store.Store, mod func(*Options)) *Server {
	t.Helper()
	opt := Options{Source: Static{Store: st}, Rules: mustRules(t), Auth: tokens(t), Now: func() time.Time { return now }}
	if mod != nil {
		mod(&opt)
	}
	s, err := New(opt)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type response struct {
	code int
	hdr  http.Header
	body []byte
}

func get(t testing.TB, h http.Handler, token, target string) response {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return response{rec.Code, rec.Header(), rec.Body.Bytes()}
}

// schema compiles one component schema of openapi.json.
func schema(t testing.TB, name string) *jsonschema.Schema {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(OpenAPI()))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("openapi.json", doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile("openapi.json#/components/schemas/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return sch
}

// conforms checks a response body against the schema OpenAPI names for it.
func conforms(t testing.TB, r response, name string) {
	t.Helper()
	if ct := r.hdr.Get("Content-Type"); ct != "application/json" {
		t.Errorf("content type %q", ct)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(r.body))
	if err != nil {
		t.Fatalf("not JSON: %v\n%s", err, r.body)
	}
	if err := schema(t, name).Validate(inst); err != nil {
		t.Errorf("response does not match %s: %v\n%s", name, err, r.body)
	}
}

func decode[T any](t testing.TB, r response) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(r.body, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestE2EUnexplainedOnFixtures(t *testing.T) {
	rs := mustRules(t)
	s := newServer(t, loadFixtures(t, rs), nil)
	r := get(t, s, tokenA, "/sec/change/unexplained")
	if r.code != http.StatusOK {
		t.Fatalf("status %d: %s", r.code, r.body)
	}
	conforms(t, r, "UnexplainedPage")
	page := decode[UnexplainedResponse](t, r)
	if page.Org != "org-a" || page.Matched == 0 || len(page.Groups) == 0 || !page.Partial || page.Engine != unexplained.EngineAttrib {
		t.Fatalf("page %+v", page)
	}
	if page.Progress.Counts.Unexplained != page.Matched {
		t.Errorf("unfiltered matched %d != unexplained %d", page.Matched, page.Progress.Counts.Unexplained)
	}
	for i, g := range page.Groups {
		if i > 0 && g.Newest.After(page.Groups[i-1].Newest) {
			t.Errorf("groups not newest first at %d", i)
		}
		for j, c := range g.Changes {
			if j > 0 && c.OccurredAt.After(g.Changes[j-1].OccurredAt) {
				t.Errorf("changes of %s not newest first", g.Subject)
			}
			if len(c.Reasons) == 0 || len(c.Text.Why) != len(c.Reasons) || len(c.Attribution.Evidence) == 0 {
				t.Errorf("change %s does not explain itself: %+v", c.ID, c)
			}
			for _, part := range []string{c.Text.When, c.Text.How, c.Text.Resource} {
				if !strings.Contains(c.Text.Sentence, part) {
					t.Errorf("sentence %q lacks %q", c.Text.Sentence, part)
				}
			}
			if c.Account != "111111111111" && c.Account != "222222222222" {
				t.Errorf("account %q", c.Account)
			}
		}
	}

	// The headline fixture: a console change to a security group.
	r = get(t, s, tokenA, "/sec/change/unexplained?reason=clickops")
	conforms(t, r, "UnexplainedPage")
	click := decode[UnexplainedResponse](t, r)
	if click.Matched != 1 || click.Groups[0].EntityType != "ec2_security_group" || click.Groups[0].Changes[0].Path != unexplained.PathConsole {
		t.Fatalf("clickops %+v", click.Groups)
	}
	if !strings.Contains(click.Groups[0].Changes[0].Text.Sentence, "by hand in the AWS console") {
		t.Errorf("sentence %q", click.Groups[0].Changes[0].Text.Sentence)
	}

	newest, oldest := page.Groups[0].Newest, page.Groups[0].Newest
	for _, g := range page.Groups {
		for _, c := range g.Changes {
			if c.OccurredAt.Before(oldest) {
				oldest = c.OccurredAt
			}
		}
	}
	newestDay := newest.Format(time.DateOnly)
	afterNewest := newest.Add(time.Second).Format(time.RFC3339)
	beforeOldest := oldest.AddDate(0, 0, -1).Format(time.DateOnly)
	for _, c := range []struct {
		q    string
		want func(int) bool
	}{
		{"reason=unattributed", func(n int) bool { return n > 0 && n < page.Matched }},
		{"reason=clickops,unattributed&reason=low_confidence", func(n int) bool { return n == page.Matched }},
		{"managed_in_code=unknown", func(n int) bool { return n == page.Matched }},
		{"managed_in_code=no", func(n int) bool { return n == 0 }},
		{"account=999999999999", func(n int) bool { return n == 0 }},
		// Dates come from the data, so regenerated fixtures keep the test valid.
		{"from=" + newestDay + "&to=" + newestDay, func(n int) bool { return n > 0 }},
		{"from=" + afterNewest, func(n int) bool { return n == 0 }},
		{"to=" + beforeOldest, func(n int) bool { return n == 0 }},
		{"from=" + oldest.Format(time.RFC3339) + "&to=" + afterNewest, func(n int) bool { return n == page.Matched }},
		{"resource=" + click.Groups[0].Subject, func(n int) bool { return n == 1 }},
		{"org=org-a", func(n int) bool { return n == page.Matched }},
	} {
		r := get(t, s, tokenA, "/sec/change/unexplained?"+c.q)
		conforms(t, r, "UnexplainedPage")
		if got := decode[UnexplainedResponse](t, r); !c.want(got.Matched) {
			t.Errorf("%s: matched %d of %d", c.q, got.Matched, page.Matched)
		}
	}

	// Paging one group at a time visits every group once.
	var seen []string
	next := "/sec/change/unexplained?limit=1&per_group=1"
	for next != "" {
		r := get(t, s, tokenA, next)
		conforms(t, r, "UnexplainedPage")
		p := decode[UnexplainedResponse](t, r)
		for _, g := range p.Groups {
			seen = append(seen, g.EntityKey)
		}
		next = ""
		if p.NextCursor != "" {
			next = "/sec/change/unexplained?limit=1&per_group=1&cursor=" + p.NextCursor
		}
	}
	if len(seen) != len(page.Groups) || len(slices.Compact(slices.Sorted(slices.Values(seen)))) != len(seen) {
		t.Errorf("paged %d groups (%v), want %d distinct", len(seen), seen, len(page.Groups))
	}

	// The event detail carries the evidence of every change of the event.
	id := click.Groups[0].Changes[0].ID
	r = get(t, s, tokenA, "/sec/change/events/"+id)
	conforms(t, r, "Event")
	ev := decode[EventResponse](t, r)
	if ev.ID != id || len(ev.Changes) == 0 || !ev.Changes[0].Attribution.ClickOps {
		t.Errorf("event %+v", ev)
	}

	r = get(t, s, tokenA, "/sec/change/progress")
	conforms(t, r, "ProgressResponse")
	if p := decode[ProgressResponse](t, r); len(p.Backfill.Regions) == 0 || p.Counts.Changes == 0 {
		t.Errorf("progress %+v", p)
	}
}

func TestCrossOrgIsNotFound(t *testing.T) {
	rs := mustRules(t)
	s := newServer(t, loadFixtures(t, rs), nil)
	b := decode[UnexplainedResponse](t, get(t, s, tokenB, "/sec/change/unexplained"))
	if b.Org != "org-b" || len(b.Groups) != 1 {
		t.Fatalf("org-b sees %+v", b.Groups)
	}
	idB := b.Groups[0].Changes[0].ID
	if r := get(t, s, tokenB, "/sec/change/events/"+idB); r.code != http.StatusOK {
		t.Fatalf("own event: %d", r.code)
	}
	a := decode[UnexplainedResponse](t, get(t, s, tokenA, "/sec/change/unexplained"))
	for _, g := range a.Groups {
		for _, c := range g.Changes {
			if c.ID == idB {
				t.Fatal("org-a's list holds org-b's change")
			}
		}
	}
	for _, target := range []string{
		"/sec/change/events/" + idB,                               // another org's event
		"/sec/change/events/00000000-0000-0000-0000-000000000000", // no such event
		"/sec/change/unexplained?org=org-b",                       // another org named outright
		"/sec/change/progress?org=org-b",
		"/sec/change/events/" + idB + "?org=org-b",
	} {
		r := get(t, s, tokenA, target)
		if r.code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", target, r.code)
		}
		conforms(t, r, "Error")
		if strings.Contains(string(r.body), "org-b") {
			t.Errorf("%s: 404 body names the other org: %s", target, r.body)
		}
	}
	for _, tok := range []string{"", "wrong-token-0000000000"} {
		r := get(t, s, tok, "/sec/change/unexplained")
		if r.code != http.StatusUnauthorized || r.hdr.Get("WWW-Authenticate") == "" {
			t.Errorf("token %q: %d", tok, r.code)
		}
		conforms(t, r, "Error")
	}
}

func TestBadRequests(t *testing.T) {
	s := newServer(t, store.NewMemory(), nil)
	for _, q := range []string{
		"reason=bogus", "reason=not_in_code", "limit=0", "limit=x", "limit=201", "per_group=501",
		"from=yesterday", "to=2026-13-01", "cursor=%25%25", "managed_in_code=maybe",
	} {
		r := get(t, s, tokenA, "/sec/change/unexplained?"+q)
		if r.code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, r.code)
		}
		conforms(t, r, "Error")
	}
	if r := get(t, s, tokenA, "/classic/unexplained?limit=0"); r.code != http.StatusBadRequest || !strings.Contains(string(r.body), "limit") {
		t.Errorf("page bad request: %d %s", r.code, r.body)
	}
	req := httptest.NewRequest(http.MethodPost, "/sec/change/unexplained", nil)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", rec.Code)
	}
	if r := get(t, s, tokenA, "/nope"); r.code != http.StatusNotFound {
		t.Errorf("unknown path: %d", r.code)
	}
}

func TestOpenAPIDescribesTheRoutes(t *testing.T) {
	var doc struct {
		OpenAPI string                    `json:"openapi"`
		Paths   map[string]map[string]any `json:"paths"`
	}
	if err := json.Unmarshal(OpenAPI(), &doc); err != nil {
		t.Fatal(err)
	}
	var described []string
	for p, ops := range doc.Paths {
		for m := range ops {
			described = append(described, strings.ToUpper(m)+" "+p)
		}
	}
	slices.Sort(described)
	if want := slices.Sorted(slices.Values(APIRoutes)); !slices.Equal(described, want) || doc.OpenAPI != "3.1.0" {
		t.Errorf("openapi.json describes %v, the server routes %v", described, want)
	}
	s := newServer(t, store.NewMemory(), func(o *Options) { o.Auth = SingleOrg("local") })
	r := get(t, s, "", "/sec/change/openapi.json")
	if r.code != http.StatusOK || !bytes.Equal(r.body, OpenAPI()) {
		t.Error("openapi.json not served as is")
	}
	// Every component schema compiles.
	var comp struct {
		Components struct {
			Schemas map[string]any `json:"schemas"`
		} `json:"components"`
	}
	_ = json.Unmarshal(OpenAPI(), &comp)
	for name := range comp.Components.Schemas {
		schema(t, name)
	}
	docs, err := os.ReadFile("../../docs/openapi.json")
	if err != nil || !bytes.Equal(docs, OpenAPI()) {
		t.Error("docs/openapi.json is stale: run go generate ./...")
	}
}

func TestPage(t *testing.T) {
	rs := mustRules(t)
	st := loadFixtures(t, rs)
	s := newServer(t, st, func(o *Options) { o.Auth = SingleOrg("org-a") })
	r := get(t, s, "", "/classic/unexplained")
	if r.code != http.StatusOK || !strings.HasPrefix(r.hdr.Get("Content-Type"), "text/html") {
		t.Fatalf("page %d %s", r.code, r.hdr.Get("Content-Type"))
	}
	html := string(r.body)
	api := decode[UnexplainedResponse](t, get(t, s, "", "/sec/change/unexplained"))
	for _, g := range api.Groups {
		for _, c := range g.Changes {
			for _, want := range append([]string{c.Text.Sentence, c.ID}, c.Text.Why...) {
				if !strings.Contains(html, template_escape(want)) {
					t.Errorf("page lacks %q", want)
				}
			}
		}
	}
	for _, want := range []string{
		`<meta http-equiv="refresh" content="10">`, "Reading CloudTrail history", `<progress class="bar"`,
		`media="(prefers-color-scheme: dark)" srcset="/static/logo-dark.svg"`, "Made in the console", "History read by account and region",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(html, "style=") || strings.Contains(html, "<script") {
		t.Error("the page must need no inline style or script (CSP)")
	}
	if !strings.Contains(r.hdr.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Error("CSP missing")
	}

	// Filters and the pager link keep the query.
	r = get(t, s, "", "/classic/unexplained?limit=1&reason=unattributed&managed_in_code=no&from=2026-10-01&to=2026-10-31")
	html = string(r.body)
	for _, want := range []string{`value="2026-10-01"`, `value="2026-10-31"`, `value="unattributed" checked`, `value="no" checked`, "Nothing unexplained"} {
		if !strings.Contains(html, want) {
			t.Errorf("filtered page lacks %q", want)
		}
	}
	r = get(t, s, "", "/classic/unexplained?limit=1&per_group=1")
	if !strings.Contains(string(r.body), "Older resources") || !strings.Contains(string(r.body), "cursor=") {
		t.Error("pager link missing")
	}
	truncated := false
	for _, g := range decode[UnexplainedResponse](t, get(t, s, "", "/sec/change/unexplained?per_group=1")).Groups {
		truncated = truncated || g.Truncated
	}
	if got := strings.Contains(string(get(t, s, "", "/classic/unexplained?per_group=1").body), "See all"); got != truncated {
		t.Errorf("See all link shown %v, a group truncated %v", got, truncated)
	}

	// Empty states.
	empty := newServer(t, store.NewMemory(), func(o *Options) { o.Auth = SingleOrg("org-a") })
	if html := string(get(t, empty, "", "/classic/unexplained").body); !strings.Contains(html, "No changes read yet") || !strings.Contains(html, "Nothing has been read yet") {
		t.Error("empty state")
	}
	full := store.NewMemory()
	if err := full.AddCoverage(context.Background(), "org-a", timeline.Interval{
		Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: "111111111111", Region: "us-east-1", EventClass: "management"},
		From:   now.Add(-100 * 24 * time.Hour), To: now, Status: timeline.CoverageBackfilled}); err != nil {
		t.Fatal(err)
	}
	done := newServer(t, full, func(o *Options) { o.Auth = SingleOrg("org-a") })
	html = string(get(t, done, "", "/classic/unexplained").body)
	if !strings.Contains(html, "History read.") || strings.Contains(html, "http-equiv=\"refresh\"") || !strings.Contains(html, "Nothing unexplained") {
		t.Errorf("complete state:\n%s", html)
	}

	if r := get(t, s, "", "/classic/"); r.code != http.StatusFound || r.hdr.Get("Location") != "/classic/unexplained" {
		t.Errorf("classic root: %d %s", r.code, r.hdr.Get("Location"))
	}
}

// template_escape is how html/template writes text the tests look for.
func template_escape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;", "+", "&#43;")
	return r.Replace(s)
}

func TestStaticBrandFilesAreTheKit(t *testing.T) {
	s := newServer(t, store.NewMemory(), func(o *Options) { o.Auth = SingleOrg("local") })
	for _, f := range []string{"logo-light.svg", "logo-dark.svg", "icon.svg"} {
		want, err := os.ReadFile("../../docs/brand/" + f)
		if err != nil {
			t.Fatal(err)
		}
		r := get(t, s, "", "/static/"+f)
		if r.code != http.StatusOK || !bytes.Equal(r.body, want) || r.hdr.Get("Content-Type") != "image/svg+xml" {
			t.Errorf("%s differs from docs/brand: run go generate ./...", f)
		}
	}
	if r := get(t, s, "", "/static/page.css"); r.code != http.StatusOK || !strings.Contains(string(r.body), "prefers-color-scheme: dark") {
		t.Error("page.css")
	}
	for _, f := range []string{"missing.svg", "x"} {
		if r := get(t, s, "", "/static/"+f); r.code != http.StatusNotFound {
			t.Errorf("%s: %d", f, r.code)
		}
	}
}

func TestTimeToFirstInsight(t *testing.T) {
	rs := mustRules(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "onboarding.jsonl")
	ob, err := telemetry.OpenOnboarding(path)
	if err != nil {
		t.Fatal(err)
	}
	connected := now.Add(-5 * time.Minute)
	if err := ob.Connect("org-a", connected, telemetry.Run{}); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	s := newServer(t, loadFixtures(t, rs), func(o *Options) {
		o.Auth, o.Onboarding = SingleOrg("org-a"), ob
		o.Log = slogText(&logs)
	})
	// A page with nothing to show does not count.
	if r := get(t, s, "", "/classic/unexplained?account=999999999999"); r.code != http.StatusOK || ob.Shown("org-a") != nil {
		t.Fatal("an empty page must not count as shown")
	}
	get(t, s, "", "/classic/unexplained")
	get(t, s, "", "/sec/change/unexplained")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		t.Fatalf("want connected + one first_unexplained_shown line, got:\n%s", b)
	}
	var l telemetry.OnboardingLine
	if err := json.Unmarshal([]byte(lines[1]), &l); err != nil {
		t.Fatal(err)
	}
	if l.Event != telemetry.EventFirstUnexplainedShown || l.Via != "page" || l.TimeToFirstInsightMS == nil ||
		*l.TimeToFirstInsightMS != (5*time.Minute).Milliseconds() || l.Unexplained == 0 || l.UnexplainedShare == nil || l.BackfillRead == nil {
		t.Errorf("line %+v", l)
	}
	if !strings.Contains(logs.String(), "first unexplained change shown") {
		t.Error("not logged")
	}
	p := decode[ProgressResponse](t, get(t, s, "", "/sec/change/progress"))
	if p.Onboarding.ConnectedAt == nil || p.Onboarding.TimeToFirstInsightMS == nil || p.Onboarding.TargetMS != 30*60*1000 {
		t.Errorf("onboarding %+v", p.Onboarding)
	}
	html := string(get(t, s, "", "/classic/unexplained").body)
	if !strings.Contains(html, "First unexplained change shown 5m0s after connecting, within the 30-minute target") ||
		!strings.Contains(html, "Account connected 5 minutes ago") {
		t.Errorf("page lacks the onboarding line")
	}

	// The backfill window ends at the connect time.
	if !p.Backfill.WindowTo.Equal(connected) {
		t.Errorf("window ends %v, want %v", p.Backfill.WindowTo, connected)
	}

	// An org with no connect line still records when it was first shown.
	ob2, _ := telemetry.OpenOnboarding(filepath.Join(dir, "other.jsonl"))
	s2 := newServer(t, loadFixtures(t, rs), func(o *Options) { o.Auth, o.Onboarding = SingleOrg("org-a"), ob2 })
	get(t, s2, "", "/sec/change/unexplained")
	if l := ob2.Shown("org-a"); l == nil || l.Via != "api" || l.TimeToFirstInsightMS != nil {
		t.Errorf("no-connect line %+v", l)
	}
	html = string(get(t, s2, "", "/classic/unexplained").body)
	if !strings.Contains(html, "No connect time recorded") {
		t.Error("page must say when no connect time is known")
	}

	// A log that cannot be written is a warning, never a failed request.
	// The log's directory turns out to be a file when the line is written.
	blocker := filepath.Join(dir, "blocker")
	bad, err := telemetry.OpenOnboarding(filepath.Join(blocker, "x.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blocker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	logs.Reset()
	s3 := newServer(t, loadFixtures(t, rs), func(o *Options) {
		o.Auth, o.Onboarding, o.Log = SingleOrg("org-a"), bad, slogText(&logs)
	})
	if r := get(t, s3, "", "/sec/change/unexplained"); r.code != http.StatusOK || !strings.Contains(logs.String(), "onboarding line not written") {
		t.Errorf("unwritable log: %d %s", r.code, logs.String())
	}
}

func TestTelemetry(t *testing.T) {
	tel := telemetry.NewServe(RouteNames())
	s := newServer(t, loadFixtures(t, mustRules(t)), func(o *Options) { o.Tel = tel })
	if s.OrgSummaries() != nil {
		t.Error("no org served yet")
	}
	for range 3 {
		get(t, s, tokenA, "/sec/change/unexplained")
	}
	get(t, s, "", "/sec/change/unexplained")
	get(t, s, tokenA, "/sec/change/events/nope")
	get(t, s, tokenA, "/static/icon.svg")
	sum := tel.Summary(s.OrgSummaries())
	u := sum.Routes["api_unexplained"]
	if u.Requests != 4 || u.Status["2xx"] != 3 || u.Status["4xx"] != 1 || u.ResponseBytes == 0 || len(u.LatencyUS) == 0 {
		t.Errorf("api_unexplained %+v", u)
	}
	if e := sum.Routes["api_event"]; e.Requests != 1 || e.Status["4xx"] != 1 {
		t.Errorf("api_event %+v", e)
	}
	if st := sum.Routes["static"]; st.Requests != 1 || st.Status["2xx"] != 1 {
		t.Errorf("static %+v", st)
	}
	org := sum.Orgs["org-a"]
	if org.Changes == 0 || org.Unexplained == 0 || org.UnexplainedShare == nil {
		t.Errorf("org summary %+v", org)
	}
	if len(sum.Routes) != len(RouteNames()) {
		t.Errorf("routes %v", sum.Routes)
	}
}

type failing struct{}

func (failing) Attribute(context.Context, *timeline.Row) (unexplained.Attribution, error) {
	return unexplained.Attribution{}, errors.New("engine down")
}

func (failing) Name() string { return "failing" }

type brokenStore struct{ store.Store }

func (brokenStore) Coverage(context.Context, string) ([]timeline.Interval, error) {
	return nil, errors.New("coverage unavailable")
}

func TestInternalErrors(t *testing.T) {
	st := loadFixtures(t, mustRules(t))
	var logs bytes.Buffer
	s := newServer(t, st, func(o *Options) { o.Attributor, o.Log = failing{}, slogText(&logs) })
	for _, target := range []string{"/sec/change/unexplained", "/sec/change/events/x", "/sec/change/progress", "/classic/unexplained"} {
		r := get(t, s, tokenA, target)
		if r.code != http.StatusInternalServerError || strings.Contains(string(r.body), "engine down") {
			t.Errorf("%s: %d %s", target, r.code, r.body)
		}
	}
	if !strings.Contains(logs.String(), "engine down") {
		t.Error("the cause must be logged")
	}
	s = newServer(t, brokenStore{st}, nil)
	if r := get(t, s, tokenA, "/sec/change/progress"); r.code != http.StatusInternalServerError {
		t.Errorf("coverage error: %d", r.code)
	}
	if engineName(failing{}) != "failing" || engineName(struct{ unexplained.Attributor }{}) == "" {
		t.Error("engineName")
	}
	if _, err := New(Options{}); err == nil {
		t.Error("New without options must fail")
	}
	if _, err := newServerErr(Options{Source: Static{st}, Rules: mustRules(t), Auth: SingleOrg("x"), MinConfidence: "none"}); err != nil {
		t.Fatal(err)
	}
}

func newServerErr(o Options) (*Server, error) { return New(o) }

func TestParseTokens(t *testing.T) {
	for _, bad := range []string{"", " , ", "org-a", "=" + tokenA, "org-a=short"} {
		if _, err := ParseTokens(bad); err == nil {
			t.Errorf("%q accepted", bad)
		} else if strings.Contains(err.Error(), "short") && bad != "org-a=short" {
			t.Errorf("error echoes input: %v", err)
		}
	}
	if _, err := ParseTokens("org-a=short"); err == nil || strings.Contains(err.Error(), "short\"") {
		t.Errorf("a bad token must not be echoed: %v", err)
	}
	if org, err := (SingleOrg("x")).Org(nil); err != nil || org != "x" {
		t.Error("SingleOrg")
	}
}

func TestFileSource(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "timeline.jsonl")
	fs, err := NewFileSource(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, gen := fs.Current(); gen != 0 {
		t.Errorf("missing file: gen %d", gen)
	}
	write := func(st *store.Memory) {
		t.Helper()
		var b bytes.Buffer
		if err := st.Save(&b); err != nil {
			t.Fatal(err)
		}
		tmp := path + ".tmp"
		if err := os.WriteFile(tmp, b.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, path); err != nil {
			t.Fatal(err)
		}
	}
	write(store.NewMemory())
	if changed, err := fs.Reload(); !changed || err != nil {
		t.Fatalf("first reload: %v %v", changed, err)
	}
	if changed, _ := fs.Reload(); changed {
		t.Error("unchanged file reloaded")
	}
	write(loadFixtures(t, mustRules(t)))
	if changed, err := fs.Reload(); !changed || err != nil {
		t.Fatalf("second reload: %v %v", changed, err)
	}
	st, gen := fs.Current()
	if subs, _ := st.Subjects(context.Background(), "org-a"); gen != 2 || len(subs) == 0 {
		t.Errorf("gen %d, %d subjects", gen, len(subs))
	}
	// A damaged file keeps the last good copy.
	if err := os.WriteFile(path, []byte("{\"schema\":\"other\"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Reload(); err == nil {
		t.Error("damaged file accepted")
	}
	if _, g := fs.Current(); g != 2 {
		t.Error("last good copy replaced")
	}
	// Watch logs the failure and stops with its context.
	var logs bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { fs.Watch(ctx, time.Millisecond, slogText(&logs)); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(syncString(&logs), "state not reloaded") && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	<-done
	if !strings.Contains(syncString(&logs), "state not reloaded") {
		t.Error("watch did not log the failure")
	}
	if _, err := NewFileSource(path); err == nil {
		t.Error("NewFileSource on a damaged file must fail")
	}
	if os.Geteuid() != 0 {
		// Permission checks do not apply to root.
		if err := os.Chmod(path, 0o000); err != nil {
			t.Fatal(err)
		}
		if _, err := fs.Reload(); err == nil {
			t.Error("unreadable file accepted")
		}
		if err := os.Chmod(dir, 0o000); err != nil {
			t.Fatal(err)
		}
		_, err := fs.Reload()
		_ = os.Chmod(dir, 0o755)
		if err == nil {
			t.Error("unreadable directory accepted")
		}
	}
}

// BenchmarkUnexplainedAPI measures the list endpoint with telemetry off and
// on (AGENTS.md: prove the overhead). The index is built once before the
// timer starts, so the numbers are the request path: auth, filter, page,
// JSON, and the telemetry wrapper.
func BenchmarkUnexplainedAPI(b *testing.B) {
	st := loadFixtures(b, mustRules(b))
	for _, on := range []bool{false, true} {
		name := "telemetry=off"
		if on {
			name = "telemetry=on"
		}
		b.Run(name, func(b *testing.B) {
			s := newServer(b, st, func(o *Options) {
				if on {
					o.Tel = telemetry.NewServe(RouteNames())
				}
			})
			req := httptest.NewRequest(http.MethodGet, "/sec/change/unexplained", nil)
			req.Header.Set("Authorization", "Bearer "+tokenA)
			s.ServeHTTP(httptest.NewRecorder(), req)
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				rec := httptest.NewRecorder()
				s.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					b.Fatal(rec.Code)
				}
			}
		})
	}
}

// lowered reports every attribution of the wrapped engine at low confidence,
// so repository changes show up on the page as unexplained.
type lowered struct{ unexplained.Attributor }

func (l lowered) Attribute(ctx context.Context, r *timeline.Row) (unexplained.Attribution, error) {
	a, err := l.Attributor.Attribute(ctx, r)
	a.Confidence = unexplained.ConfidenceLow
	return a, err
}

// TestGitHubIDs: a write from a GitHub OIDC session whose token used the
// immutable subject carries GitHub's owner and repo ids through the API and
// the page; a write from a plain-subject session carries neither.
func TestGitHubIDs(t *testing.T) {
	const (
		immutableWrite = "7e570000-0000-4000-8000-000000000006" // fixtures/cloudtrail-real/gha_oidc_immutable_put_bucket_tagging.json
		plainWrite     = "d6a23ec5-ebb5-49da-9bb2-919bcdfbfbd5" // fixtures/cloudtrail/gha_oidc_followup_put_role_policy.json
	)
	rs := mustRules(t)
	paths, err := filepath.Glob("../../fixtures/cloudtrail-real/gha_oidc_immutable_*.json")
	if err != nil {
		t.Fatal(err)
	}
	paths = append(paths, "../../fixtures/cloudtrail/gha_oidc_assume_role.json", "../../fixtures/cloudtrail/gha_oidc_followup_put_role_policy.json")
	st := store.NewMemory()
	ctx := context.Background()
	in := ingest.New(ingest.Options{Store: st, Now: func() time.Time { return now },
		Normalizer: &normalize.Normalizer{Rules: rs, Org: "org-a", Mode: timeline.ModeBackfill}})
	for _, p := range paths {
		if strings.HasSuffix(p, ".expected.json") {
			continue
		}
		if err := in.File(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := in.Finish(ctx); err != nil {
		t.Fatal(err)
	}

	s := newServer(t, st, nil)
	r := get(t, s, tokenA, "/sec/change/events/"+immutableWrite)
	conforms(t, r, "Event")
	ev := decode[EventResponse](t, r)
	if len(ev.Changes) == 0 {
		t.Fatalf("immutable write: %s", r.body)
	}
	for _, c := range ev.Changes {
		if a := c.Attribution; a.ActorKind != unexplained.ActorRepo || a.OwnerID != "10000001" || a.RepoID != "20000001" {
			t.Errorf("immutable write: %+v", a)
		}
	}
	r = get(t, s, tokenA, "/sec/change/events/"+plainWrite)
	conforms(t, r, "Event")
	ev = decode[EventResponse](t, r)
	if len(ev.Changes) == 0 || ev.Changes[0].Attribution.ActorKind != unexplained.ActorRepo {
		t.Fatalf("plain write: %s", r.body)
	}
	if bytes.Contains(r.body, []byte(`"owner_id"`)) || bytes.Contains(r.body, []byte(`"repo_id"`)) {
		t.Errorf("plain-subject write must omit the ids: %s", r.body)
	}

	// The page shows the ids only on the change that has them.
	low := newServer(t, st, func(o *Options) {
		at, err := DefaultAttributor(ctx, st, "org-a")
		if err != nil {
			t.Fatal(err)
		}
		o.Attributor, o.Auth = lowered{at}, SingleOrg("org-a")
	})
	html := string(get(t, low, "", "/classic/unexplained").body)
	if !strings.Contains(html, plainWrite) || !strings.Contains(html, immutableWrite) {
		t.Fatal("both repository writes must be listed when reported at low confidence")
	}
	if n := strings.Count(html, "<dt>GitHub ids</dt>"); n != 1 || !strings.Contains(html, "repository <code>20000001</code>, owner <code>10000001</code>") {
		t.Errorf("GitHub ids shown %d times; want once, on the immutable-subject write", n)
	}
}
