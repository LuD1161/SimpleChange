// Package server serves SimpleChange's "Unexplained changes" API and page.
//
// The API is described in openapi.json (served at /sec/change/openapi.json
// and copied to docs/openapi.json); a test checks every handler's responses
// against it. The page is plain HTML from html/template with no JavaScript,
// served by the same binary, so there is no separate frontend to build or
// run (see docs/adr/0001-unexplained-page-served-by-simplechange.md).
package server

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/LuD1161/SimpleChange/internal/attrib"
	"github.com/LuD1161/SimpleChange/internal/ids"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/unexplained"
)

//go:embed openapi.json
var openAPI []byte

// OpenAPI returns the API description.
func OpenAPI() []byte { return openAPI }

// Route names, as telemetry reports them. Their order is the index Observe
// takes.
var routeNames = []string{
	"api_unexplained", "api_event", "api_progress", "api_openapi",
	"page_root", "page_unexplained", "static", "not_found",
	"api_changes", "page_changes",
	"api_event_raw", "page_event_raw",
	"web_app", "web_asset",
	"api_v2_meta", "api_v2_summary", "api_v2_resources", "api_v2_resource",
	"api_v2_timeline", "api_v2_graph", "api_v2_search", "api_v2_unexplained", "api_v2_facet",
	"api_v2_resources_csv", "api_v2_changes_csv",
}

const (
	routeAPIUnexplained = iota
	routeAPIEvent
	routeAPIProgress
	routeAPIOpenAPI
	routePageRoot
	routePageUnexplained
	routeStatic
	routeNotFound
	routeAPIChanges
	routePageChanges
	routeAPIEventRaw
	routePageEventRaw
	routeWebApp
	routeWebAsset
	routeAPIV2Meta
	routeAPIV2Summary
	routeAPIV2Resources
	routeAPIV2Resource
	routeAPIV2Timeline
	routeAPIV2Graph
	routeAPIV2Search
	routeAPIV2Unexplained
	routeAPIV2Facet
	routeAPIV2ResourcesCSV
	routeAPIV2ChangesCSV
)

// RouteNames returns the route names telemetry counts.
func RouteNames() []string { return routeNames }

// APIRoutes lists the API's method and path patterns; the OpenAPI test checks
// that the document describes exactly these.
var APIRoutes = []string{
	"GET /sec/change/unexplained",
	"GET /sec/change/events/{id}",
	"GET /sec/change/events/{id}/raw",
	"GET /sec/change/changes",
	"GET /sec/change/progress",
	"GET /sec/change/openapi.json",
}

// Defaults.
const (
	DefaultBackfillDays  = 90
	DefaultMinConfidence = unexplained.ConfidenceMedium
	// RefreshSeconds is how often the page reloads itself while the backfill
	// is still reading.
	RefreshSeconds = 10
)

// Options configures a Server.
type Options struct {
	Source Source
	Rules  *rules.Set
	Auth   Auth
	// Attributor, when set, attributes every org's changes (tests). Otherwise
	// AttributorFor builds one per org and store generation; nil means the
	// attribution engine with no options (DefaultAttributor).
	Attributor    unexplained.Attributor
	AttributorFor func(ctx context.Context, st store.Store, org string) (unexplained.Attributor, error)
	MinConfidence string                // "" means DefaultMinConfidence
	BackfillDays  int                   // 0 means DefaultBackfillDays
	Now           func() time.Time      // nil means time.Now
	Tel           *telemetry.Serve      // nil turns telemetry off
	Onboarding    *telemetry.Onboarding // nil turns the onboarding log off
	Log           *slog.Logger          // nil discards
	// FullRecord reads a summary's full record back from its log file, or
	// returns it unchanged with a sentence saying why it could not. Nil
	// means none can be read.
	FullRecord func(ctx context.Context, r store.RawRecord) (store.RawRecord, string)
	// Command and Args describe the run, for the onboarding log.
	Command string
	Args    []string
	Started time.Time
}

// Server answers the API and page requests.
type Server struct {
	opt Options
	mux *http.ServeMux

	mu    sync.Mutex
	cache map[string]*cached
	// builds holds each org's index build counts and times (telemetry).
	builds map[string]*buildStats
}

type cached struct {
	gen     uint64
	ix      *unexplained.Index
	bf      unexplained.Backfill
	engine  string
	dropped store.DroppedSummary
	// web is the web UI's index, built on first use (webOnce).
	webOnce sync.Once
	web     *webIndex
}

// DefaultAttributor is the attribution engine over the org's stored STS
// sessions and the owner tags its timeline holds.
func DefaultAttributor(ctx context.Context, st store.Store, org string) (unexplained.Attributor, error) {
	e, err := attrib.NewForStore(ctx, st, org, attrib.Options{})
	if err != nil {
		return nil, err
	}
	if err := e.LoadManual(ctx, st, org, nil); err != nil {
		return nil, err
	}
	if err := e.ReadStored(ctx, st, org, attrib.Config{}, nil, nil, nil); err != nil {
		return nil, err
	}
	return unexplained.Engine{E: e}, nil
}

// New returns a Server.
func New(opt Options) (*Server, error) {
	if opt.Source == nil || opt.Rules == nil || opt.Auth == nil {
		return nil, errors.New("server: Source, Rules and Auth are required")
	}
	if opt.AttributorFor == nil {
		opt.AttributorFor = DefaultAttributor
	}
	if opt.MinConfidence == "" {
		opt.MinConfidence = DefaultMinConfidence
	}
	if opt.BackfillDays <= 0 {
		opt.BackfillDays = DefaultBackfillDays
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.New(slog.DiscardHandler)
	}
	s := &Server{opt: opt, mux: http.NewServeMux(), cache: map[string]*cached{}, builds: map[string]*buildStats{}}
	s.handle("GET /sec/change/unexplained", routeAPIUnexplained, s.apiUnexplained)
	s.handle("GET /sec/change/events/{id}", routeAPIEvent, s.apiEvent)
	s.handle("GET /sec/change/events/{id}/raw", routeAPIEventRaw, s.apiEventRaw)
	s.handle("GET /sec/change/changes", routeAPIChanges, s.apiChanges)
	s.handle("GET /sec/change/progress", routeAPIProgress, s.apiProgress)
	s.handle("GET /sec/change/openapi.json", routeAPIOpenAPI, s.apiOpenAPI)
	// The web UI's API (v2.go) and the app itself (webui.go).
	v2 := []http.HandlerFunc{s.apiV2Meta, s.apiV2Summary, s.apiV2Resources, s.apiV2Resource,
		s.apiV2Timeline, s.apiV2Graph, s.apiV2Search, s.apiV2Unexplained, s.apiV2Facet,
		s.apiV2ResourcesCSV, s.apiV2ChangesCSV}
	for i, pattern := range V2Routes {
		s.handle(pattern, routeAPIV2Meta+i, v2[i])
	}
	for _, pattern := range SPARoutes {
		s.handle(pattern, routeWebApp, serveSPA)
	}
	s.handle("GET /assets/", routeWebAsset, serveWebAsset)
	s.handle("GET /icon.svg", routeWebAsset, serveWebAsset)
	// The pages without JavaScript, kept under /classic/ (ADR-0018).
	s.handle("GET /classic/{$}", routePageRoot, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/classic/unexplained", http.StatusFound)
	})
	s.handle("GET /classic/unexplained", routePageUnexplained, s.pageUnexplained)
	s.handle("GET /classic/changes", routePageChanges, s.pageChanges)
	s.handle("GET /classic/events/{id}/raw", routePageEventRaw, s.pageEventRaw)
	s.handle("GET /static/{file}", routeStatic, serveStatic)
	// GET only: another method on a known path is answered 405 by the mux.
	s.handle("GET /", routeNotFound, func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	return s, nil
}

// CSP is the Content-Security-Policy of every response: scripts, styles,
// fonts and API calls come from this server only, and no inline script or
// style element runs.
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; " +
	"form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", CSP)
	s.mux.ServeHTTP(w, r)
}

// statusWriter records the status and size of a response for telemetry.
type statusWriter struct {
	http.ResponseWriter
	status, bytes int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += n
	return n, err
}

func (s *Server) handle(pattern string, route int, h http.HandlerFunc) {
	if s.opt.Tel == nil {
		s.mux.HandleFunc(pattern, h)
		return
	}
	tel := s.opt.Tel
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w}
		h(sw, r)
		status := sw.status
		if status == 0 {
			status = http.StatusOK
		}
		tel.Observe(route, status, time.Since(start), sw.bytes)
	})
}

// scope returns the request's org, or writes the error response. An explicit
// org parameter naming another org is answered 404: another org's data does
// not exist for this caller.
func (s *Server) scope(w http.ResponseWriter, r *http.Request) (string, bool) {
	org, err := s.opt.Auth.Org(r)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="simple-change"`)
		writeError(w, http.StatusUnauthorized, "a valid bearer token is required")
		return "", false
	}
	if q := r.URL.Query().Get("org"); q != "" && q != org {
		writeError(w, http.StatusNotFound, "not found")
		return "", false
	}
	return org, true
}

// index returns the org's index for the current store generation, building it
// once per generation.
func (s *Server) index(ctx context.Context, org string) (*cached, error) {
	return s.indexFor(ctx, org, false)
}

// buildStats counts one org's index builds.
type buildStats struct {
	builds, ahead int
	lastMS, maxMS int64
}

// BuildAhead builds org's index, and the web UI's index derived from it,
// whenever the store moves to a new
// generation, checking every interval until ctx ends, so a request finds
// the index ready instead of waiting for the build: with hundreds of
// thousands of changes a build takes seconds. A request that comes during
// a build waits for that build and then gets the generation current at
// that moment (one more build if the store moved meanwhile), never an
// older one. Errors are logged; the next request
// reports them.
func (s *Server) BuildAhead(ctx context.Context, org string, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if _, gen := s.opt.Source.Current(); !s.ready(org, gen) {
			c, err := s.indexFor(ctx, org, true)
			if err != nil && ctx.Err() == nil && s.opt.Log != nil {
				s.opt.Log.Warn("building the unexplained index ahead of requests", "org", org, "err", err)
			}
			if err == nil {
				// The web UI's index (/api/v2) is derived from it: built
				// now too, so the first page of the UI does not wait either.
				c.webOnce.Do(func() { c.web = buildWebIndex(c.ix, s.opt.Rules) })
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ready reports whether org's index for generation gen is built.
func (s *Server) ready(org string, gen uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.cache[org]
	return ok && c.gen == gen
}

func (s *Server) indexFor(ctx context.Context, org string, ahead bool) (*cached, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Read under the lock: a caller that waited for another build gets the
	// generation current when its turn comes, not the one from before.
	st, gen := s.opt.Source.Current()
	if c, ok := s.cache[org]; ok && c.gen == gen {
		return c, nil
	}
	start := time.Now()
	at := s.opt.Attributor
	if at == nil {
		var err error
		if at, err = s.opt.AttributorFor(ctx, st, org); err != nil {
			return nil, err
		}
	}
	ix, err := unexplained.Build(ctx, st, s.opt.Rules, org, at, s.opt.MinConfidence)
	if err != nil {
		return nil, err
	}
	cov, err := st.Coverage(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	dropped, err := st.DroppedWrites(ctx, org, TopNotStoredCalls)
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	end := s.opt.Now()
	if s.opt.Onboarding != nil {
		if t, ok := s.opt.Onboarding.ConnectedAt(org); ok {
			// The backfill reads the window before the account was
			// connected; what comes after is live.
			end = t
		}
	}
	c := &cached{gen: gen, ix: ix, bf: unexplained.Progress(cov, end, s.opt.BackfillDays), engine: engineName(at), dropped: dropped}
	s.cache[org] = c
	b := s.builds[org]
	if b == nil {
		b = &buildStats{}
		s.builds[org] = b
	}
	b.builds++
	if ahead {
		b.ahead++
	}
	b.lastMS = time.Since(start).Milliseconds()
	b.maxMS = max(b.maxMS, b.lastMS)
	return c, nil
}

// Onboarding is the onboarding state the API and page show.
type Onboarding struct {
	ConnectedAt          *time.Time `json:"connected_at"`
	FirstShownAt         *time.Time `json:"first_unexplained_shown_at"`
	TimeToFirstInsightMS *int64     `json:"time_to_first_insight_ms"`
	TargetMS             int64      `json:"target_ms"`
}

// TargetTimeToFirstInsight is the target: useful within 30 minutes.
const TargetTimeToFirstInsight = 30 * time.Minute

// Progress is the progress block of the API and page.
type Progress struct {
	Counts     unexplained.Counts   `json:"counts"`
	NotStored  NotStored            `json:"not_stored"`
	Backfill   unexplained.Backfill `json:"backfill"`
	Onboarding Onboarding           `json:"onboarding"`
}

// TopNotStoredCalls is how many calls NotStored lists.
const TopNotStoredCalls = 10

// NotStored is what the headline does not count: records read from
// CloudTrail that may be writes but produced no change (store.Dropped, ADR-0012), so the
// unexplained share is never read as covering them. It covers the whole
// organization over everything read; the list filters do not apply to it.
type NotStored struct {
	// Records is how many such records produced no change. Not all are
	// known writes: readonly_unknown records lack the readOnly flag.
	Records int `json:"records"`
	// Reasons counts them by why (normalize.DropReasons).
	Reasons map[string]int `json:"reasons"`
	// TopCalls are the most frequent of them, most first.
	TopCalls []store.DroppedCall `json:"top_calls"`
	// CallNames is how many distinct calls they are.
	CallNames int `json:"call_names"`
	// Since and Until bound their event times.
	Since *time.Time `json:"since"`
	Until *time.Time `json:"until"`
	// IgnoredCalls is the rule set's reviewed noise list. These calls are
	// read and counted in ingest telemetry, but neither stored nor counted
	// here.
	IgnoredCalls []string `json:"ignored_calls"`
}

func (s *Server) notStored(c *cached) NotStored {
	d := c.dropped
	n := NotStored{Records: d.Total, Reasons: d.Reasons, TopCalls: d.Calls, CallNames: d.CallNames, Since: d.Since, Until: d.Until,
		IgnoredCalls: []string{}}
	if n.Reasons == nil {
		n.Reasons = map[string]int{}
	}
	if n.TopCalls == nil {
		n.TopCalls = []store.DroppedCall{}
	}
	for _, ig := range s.opt.Rules.Ignored {
		n.IgnoredCalls = append(n.IgnoredCalls, ig.EventSource+" "+ig.EventName)
	}
	return n
}

func (s *Server) progress(org string, c *cached) Progress {
	p := Progress{Counts: c.ix.Counts(), NotStored: s.notStored(c), Backfill: c.bf, Onboarding: Onboarding{TargetMS: TargetTimeToFirstInsight.Milliseconds()}}
	if o := s.opt.Onboarding; o != nil {
		if t, ok := o.ConnectedAt(org); ok {
			p.Onboarding.ConnectedAt = &t
		}
		if l := o.Shown(org); l != nil {
			at := l.At
			p.Onboarding.FirstShownAt = &at
			p.Onboarding.TimeToFirstInsightMS = l.TimeToFirstInsightMS
		}
	}
	return p
}

// noteShown writes the time-to-first-insight line the first time an org is
// shown an unexplained change. It writes at most once per org per process.
func (s *Server) noteShown(org, via string, c *cached, shown int) {
	o := s.opt.Onboarding
	if o == nil || shown == 0 || o.Shown(org) != nil {
		return
	}
	counts := c.ix.Counts()
	read := c.bf.ReadShare
	run := telemetry.NewRun(ids.New(), s.opt.Command, s.opt.Args, s.opt.Started)
	l, err := o.FirstShown(org, telemetry.OnboardingLine{At: s.opt.Now(), Run: run, Via: via,
		Changes: counts.Changes, Unexplained: counts.Unexplained, UnexplainedShare: counts.UnexplainedShare, BackfillRead: &read})
	if err != nil {
		s.opt.Log.Warn("onboarding line not written", "err", err)
		return
	}
	if l != nil {
		attrs := []any{"org", org, "via", via}
		if l.TimeToFirstInsightMS != nil {
			attrs = append(attrs, "time_to_first_insight", time.Duration(*l.TimeToFirstInsightMS)*time.Millisecond)
		}
		s.opt.Log.Info("first unexplained change shown", attrs...)
	}
}

// OrgSummaries returns the headline numbers of every org served so far, for
// the summary line written at exit.
func (s *Server) OrgSummaries() map[string]telemetry.OrgSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cache) == 0 {
		return nil
	}
	out := map[string]telemetry.OrgSummary{}
	for org, c := range s.cache {
		n := c.ix.Counts()
		o := telemetry.OrgSummary{Changes: n.Changes, Unexplained: n.Unexplained,
			UnexplainedShare: n.UnexplainedShare, BackfillRead: c.bf.ReadShare, NoRule: n.NoRule, NotStored: c.dropped.Total}
		if b := s.builds[org]; b != nil {
			o.IndexBuilds, o.IndexBuildsAhead, o.IndexBuildMSLast, o.IndexBuildMSMax = b.builds, b.ahead, b.lastMS, b.maxMS
		}
		out[org] = o
	}
	return out
}

// Filters is the query a list request was answered with, echoed back.
type Filters struct {
	From          *time.Time           `json:"from,omitempty"`
	To            *time.Time           `json:"to,omitempty"`
	Account       string               `json:"account,omitempty"`
	Resource      string               `json:"resource,omitempty"`
	Reasons       []unexplained.Reason `json:"reasons"`
	ManagedInCode string               `json:"managed_in_code,omitempty"`
	Limit         int                  `json:"limit"`
	PerGroup      int                  `json:"per_group"`
}

// parseQuery reads the list filters. Times are RFC 3339, or a date
// (YYYY-MM-DD, UTC); a date in `to` includes that whole day.
func parseQuery(r *http.Request) (unexplained.Query, error) {
	v := r.URL.Query()
	q := unexplained.Query{Account: strings.TrimSpace(v.Get("account")), Resource: strings.TrimSpace(v.Get("resource")), Cursor: v.Get("cursor")}
	var err error
	if q.From, err = parseTime(v.Get("from"), false); err != nil {
		return q, fmt.Errorf("from: %w", err)
	}
	if q.To, err = parseTime(v.Get("to"), true); err != nil {
		return q, fmt.Errorf("to: %w", err)
	}
	for _, raw := range v["reason"] {
		for _, part := range strings.Split(raw, ",") {
			if strings.TrimSpace(part) == "" {
				continue
			}
			reason, ok := unexplained.ParseReason(part)
			if !ok {
				return q, fmt.Errorf("reason: %q is not one of clickops, unattributed, low_confidence", part)
			}
			q.Reasons = append(q.Reasons, reason)
		}
	}
	if m := v.Get("managed_in_code"); m != "" {
		if !unexplained.ValidTri(m) {
			return q, fmt.Errorf("managed_in_code: %q is not one of yes, no, unknown", m)
		}
		q.ManagedInCode = m
	}
	for _, p := range []struct {
		name string
		dst  *int
		max  int
	}{{"limit", &q.Limit, unexplained.MaxLimit}, {"per_group", &q.PerGroup, unexplained.MaxPerGroup}} {
		if s := v.Get(p.name); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 1 || n > p.max {
				return q, fmt.Errorf("%s: must be a whole number from 1 to %d", p.name, p.max)
			}
			*p.dst = n
		}
	}
	return q, nil
}

func parseTime(s string, endOfDay bool) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	t, err := time.Parse(time.DateOnly, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is neither RFC 3339 nor YYYY-MM-DD", s)
	}
	if endOfDay {
		t = t.Add(24 * time.Hour)
	}
	return t, nil
}

func filtersOf(q *unexplained.Query) Filters {
	f := Filters{Account: q.Account, Resource: q.Resource, Reasons: q.Reasons, ManagedInCode: q.ManagedInCode,
		Limit: q.Limit, PerGroup: q.PerGroup}
	if f.Reasons == nil {
		f.Reasons = []unexplained.Reason{}
	}
	if f.Limit == 0 {
		f.Limit = unexplained.DefaultLimit
	}
	if f.PerGroup == 0 {
		f.PerGroup = unexplained.DefaultPerGroup
	}
	if !q.From.IsZero() {
		t := q.From.UTC()
		f.From = &t
	}
	if !q.To.IsZero() {
		t := q.To.UTC()
		f.To = &t
	}
	return f
}

// UnexplainedResponse is the body of GET /sec/change/unexplained.
type UnexplainedResponse struct {
	Org           string              `json:"org_id"`
	GeneratedAt   time.Time           `json:"generated_at"`
	MinConfidence string              `json:"min_confidence"`
	Engine        string              `json:"attribution_engine"`
	Partial       bool                `json:"partial"`
	Filters       Filters             `json:"filters"`
	Progress      Progress            `json:"progress"`
	Groups        []unexplained.Group `json:"groups"`
	Matched       int                 `json:"matched"`
	NextCursor    string              `json:"next_cursor,omitempty"`
}

func engineName(a unexplained.Attributor) string {
	if n, ok := a.(interface{ Name() string }); ok {
		return n.Name()
	}
	return fmt.Sprintf("%T", a)
}

func (s *Server) list(r *http.Request, org string) (*UnexplainedResponse, *cached, int, error) {
	q, err := parseQuery(r)
	if err != nil {
		return nil, nil, http.StatusBadRequest, err
	}
	c, err := s.index(r.Context(), org)
	if err != nil {
		return nil, nil, http.StatusInternalServerError, err
	}
	page, err := c.ix.Query(q)
	if err != nil {
		return nil, nil, http.StatusBadRequest, err
	}
	p := s.progress(org, c)
	return &UnexplainedResponse{
		Org: org, GeneratedAt: s.opt.Now().UTC(), MinConfidence: s.opt.MinConfidence, Engine: c.engine,
		Partial: !p.Backfill.Complete, Filters: filtersOf(&q), Progress: p,
		Groups: page.Groups, Matched: page.Matched, NextCursor: page.NextCursor,
	}, c, http.StatusOK, nil
}

func (s *Server) apiUnexplained(w http.ResponseWriter, r *http.Request) {
	org, ok := s.scope(w, r)
	if !ok {
		return
	}
	resp, c, code, err := s.list(r, org)
	if err != nil {
		s.fail(w, code, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
	s.noteShown(org, "api", c, len(resp.Groups))
}

// EventResponse is the body of GET /sec/change/events/{id}.
type EventResponse struct {
	Org     string               `json:"org_id"`
	ID      string               `json:"id"`
	Changes []unexplained.Change `json:"changes"`
	// Requests are the source IP, user agent and main request fields of the
	// event's record, as stored.
	Requests []rules.Request `json:"requests,omitempty"`
}

func (s *Server) apiEvent(w http.ResponseWriter, r *http.Request) {
	org, ok := s.scope(w, r)
	if !ok {
		return
	}
	c, err := s.index(r.Context(), org)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	id := r.PathValue("id")
	changes := c.ix.Event(id)
	if len(changes) == 0 {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	st, _ := s.opt.Source.Current()
	reqs, err := requestsOf(r.Context(), st, org, id)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, EventResponse{Org: org, ID: id, Changes: changes, Requests: reqs})
}

// ChangeFilters is the query a changes request was answered with, echoed
// back.
type ChangeFilters struct {
	Identity string     `json:"identity,omitempty"`
	Resource string     `json:"resource,omitempty"`
	Account  string     `json:"account,omitempty"`
	From     *time.Time `json:"from,omitempty"`
	To       *time.Time `json:"to,omitempty"`
	Limit    int        `json:"limit"`
}

// ChangesResponse is the body of GET /sec/change/changes: every change,
// explained or not, made by one identity or to one resource.
type ChangesResponse struct {
	Org         string        `json:"org_id"`
	GeneratedAt time.Time     `json:"generated_at"`
	Engine      string        `json:"attribution_engine"`
	Partial     bool          `json:"partial"`
	Filters     ChangeFilters `json:"filters"`
	unexplained.ChangePage
}

func parseChangeQuery(r *http.Request) (unexplained.ChangeQuery, error) {
	v := r.URL.Query()
	q := unexplained.ChangeQuery{Identity: strings.TrimSpace(v.Get("identity")), Resource: strings.TrimSpace(v.Get("resource")),
		Account: strings.TrimSpace(v.Get("account")), Cursor: v.Get("cursor")}
	var err error
	if q.From, err = parseTime(v.Get("from"), false); err != nil {
		return q, fmt.Errorf("from: %w", err)
	}
	if q.To, err = parseTime(v.Get("to"), true); err != nil {
		return q, fmt.Errorf("to: %w", err)
	}
	if s := v.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > unexplained.MaxChangeLimit {
			return q, fmt.Errorf("limit: must be a whole number from 1 to %d", unexplained.MaxChangeLimit)
		}
		q.Limit = n
	}
	return q, nil
}

func (s *Server) changes(r *http.Request, org string) (*ChangesResponse, int, error) {
	q, err := parseChangeQuery(r)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	c, err := s.index(r.Context(), org)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	page, err := c.ix.Changes(q)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	f := ChangeFilters{Identity: q.Identity, Resource: q.Resource, Account: q.Account, Limit: q.Limit}
	if f.Limit == 0 {
		f.Limit = unexplained.DefaultChangeLimit
	}
	if !q.From.IsZero() {
		t := q.From.UTC()
		f.From = &t
	}
	if !q.To.IsZero() {
		t := q.To.UTC()
		f.To = &t
	}
	return &ChangesResponse{Org: org, GeneratedAt: s.opt.Now().UTC(), Engine: c.engine, Partial: !c.bf.Complete,
		Filters: f, ChangePage: page}, http.StatusOK, nil
}

func (s *Server) apiChanges(w http.ResponseWriter, r *http.Request) {
	org, ok := s.scope(w, r)
	if !ok {
		return
	}
	resp, code, err := s.changes(r, org)
	if err != nil {
		s.fail(w, code, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// ProgressResponse is the body of GET /sec/change/progress.
type ProgressResponse struct {
	Org string `json:"org_id"`
	Progress
}

func (s *Server) apiProgress(w http.ResponseWriter, r *http.Request) {
	org, ok := s.scope(w, r)
	if !ok {
		return
	}
	c, err := s.index(r.Context(), org)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, ProgressResponse{Org: org, Progress: s.progress(org, c)})
}

func (s *Server) apiOpenAPI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(openAPI)
}

func (s *Server) fail(w http.ResponseWriter, code int, err error) {
	if code >= 500 {
		s.opt.Log.Error("request failed", "err", err)
		writeError(w, code, "internal error")
		return
	}
	writeError(w, code, err.Error())
}

// ErrorResponse is the body of every error.
type ErrorResponse struct {
	Error string `json:"error"`
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, ErrorResponse{Error: msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}
