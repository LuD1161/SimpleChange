package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/unexplained"
	"github.com/LuD1161/SimpleChange/internal/view"
)

// The web UI's API (/api/v2). It serves the single-page app in web/: every
// list is filtered, sorted, counted and paged here, so the browser never
// holds the full list. Its contract is web/src/api/schemas.ts; a test
// checks each response against it (TestV2MatchesSchemas).
//
// Honesty rules: a value that is not known is null, never zero or an
// empty string; every named actor carries its confidence; partial says
// when only part of the log window was read.

// PageSize is how many rows a web list page holds.
const PageSize = 50

// Graph limits: the busiest nodes kept per column; the rest fold into one
// "+N more" node.
const GraphTopPerColumn = 10

// V2Routes lists the web UI API's method and path patterns.
var V2Routes = []string{
	"GET /api/v2/meta",
	"GET /api/v2/summary",
	"GET /api/v2/resources",
	"GET /api/v2/resources/{id}",
	"GET /api/v2/resources/{id}/timeline",
	"GET /api/v2/resources/{id}/graph",
	"GET /api/v2/search",
	"GET /api/v2/unexplained",
	"GET /api/v2/facets/{name}",
	"GET /api/v2/resources.csv",
	"GET /api/v2/changes.csv",
}

func (s *Server) web(ctx context.Context, org string) (*cached, *webIndex, error) {
	c, err := s.index(ctx, org)
	if err != nil {
		return nil, nil, err
	}
	c.webOnce.Do(func() { c.web = buildWebIndex(c.ix, s.opt.Rules) })
	return c, c.web, nil
}

// webScope answers the scope and index of a web API request, or writes the
// error.
func (s *Server) webScope(w http.ResponseWriter, r *http.Request) (string, *cached, *webIndex, bool) {
	org, ok := s.scope(w, r)
	if !ok {
		return "", nil, nil, false
	}
	c, wi, err := s.web(r.Context(), org)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return "", nil, nil, false
	}
	return org, c, wi, true
}

// ---- shared shapes ----

// V2Who is who made a change, with how sure attribution is.
type V2Who struct {
	Label string `json:"label"`
	Kind  string `json:"kind"`
	// ActorID is the person, repository or service attribution names; null
	// when nobody is linked.
	ActorID    *string `json:"actor_id"`
	Confidence string  `json:"confidence"`
	Rule       *string `json:"rule"`
}

func whoOf(c *unexplained.Change) V2Who {
	k := whoKind(c)
	w := V2Who{Label: whoLabel(c), Kind: k, Confidence: c.Attribution.Confidence, Rule: strp(c.Attribution.Rule)}
	if w.Confidence == "" {
		w.Confidence = unexplained.ConfidenceNone
	}
	if k != WhoNobody {
		w.ActorID = strp(c.Attribution.ActorID)
	}
	return w
}

func strp(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func timep(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	t = t.UTC()
	return &t
}

// V2Resource is one row of the resource list, and the resource page header.
type V2Resource struct {
	ID          string    `json:"id"`
	Key         string    `json:"key"`
	Subject     string    `json:"subject"`
	ARN         *string   `json:"arn"`
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	TypeLabel   string    `json:"type_label"`
	Account     string    `json:"account"`
	Region      *string   `json:"region"`
	FirstSeen   time.Time `json:"first_seen"`
	LastChanged time.Time `json:"last_changed"`
	LastAction  string    `json:"last_action"`
	LastWho     V2Who     `json:"last_who"`
	Deleted     bool      `json:"deleted"`
	Listed      bool      `json:"listed"`
	Changes     int       `json:"changes"`
	Unexplained int       `json:"unexplained"`
	ClickOps    int       `json:"clickops"`
}

func (wi *webIndex) resource(r *webResource) V2Resource {
	last := &wi.changes[r.Changes[0]]
	return V2Resource{ID: r.ID, Key: r.Key, Subject: r.Subject, ARN: strp(r.ARN), Name: r.Name, Type: r.Type, TypeLabel: r.TypeLabel,
		Account: r.Account, Region: strp(r.Region), FirstSeen: r.FirstSeen.UTC(), LastChanged: r.LastChanged.UTC(),
		LastAction: r.LastAction, LastWho: whoOf(last), Deleted: r.Deleted, Listed: r.Listed,
		Changes: len(r.Changes), Unexplained: r.Unexplained, ClickOps: r.ClickOps}
}

// V2Facet is one choice of a filter and how many resources it would give.
type V2Facet struct {
	Value string `json:"value"`
	Label string `json:"label"`
	Count int    `json:"count"`
}

// ---- parsing ----

func parseWebFilter(r *http.Request) webFilter {
	v := r.URL.Query()
	return webFilter{Types: listParam(v["type"]), Accounts: listParam(v["account"]), Who: listParam(v["who"]),
		Console: v.Get("console") == "1", Unlisted: v.Get("unlisted") == "1", Query: strings.TrimSpace(v.Get("q"))}
}

// listParam reads a multi-value parameter, given repeated or comma-separated.
func listParam(raw []string) []string {
	var out []string
	for _, r := range raw {
		for _, t := range strings.Split(r, ",") {
			if t = strings.TrimSpace(t); t != "" {
				out = append(out, t)
			}
		}
	}
	return out
}

func parsePage(r *http.Request) (int, error) {
	s := r.URL.Query().Get("page")
	if s == "" {
		return 1, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("page: must be a whole number from 1")
	}
	return n, nil
}

func pageOf[T any](items []T, page int) []T {
	from := (page - 1) * PageSize
	if from >= len(items) {
		return []T{}
	}
	return items[from:min(from+PageSize, len(items))]
}

// ---- meta ----

// V2Meta is what the frame shows on every page: the data badge and the
// sidebar counts.
type V2Meta struct {
	Org         string    `json:"org_id"`
	GeneratedAt time.Time `json:"generated_at"`
	// Partial is true while part of the backfill window is unread;
	// ReadShare is the part read, null when no region is known yet.
	Partial    bool       `json:"partial"`
	ReadShare  *float64   `json:"read_share"`
	WindowFrom time.Time  `json:"window_from"`
	WindowTo   time.Time  `json:"window_to"`
	OldestAt   *time.Time `json:"oldest_change_at"`
	NewestAt   *time.Time `json:"newest_change_at"`
	Resources  int        `json:"resources"`
	Changes    int        `json:"changes"`
	// Unexplained counts unexplained changes over every resource, listed or
	// not; ByReason splits them (a change can have several reasons).
	// ClickOps counts the changes made in the console, listed or not. The
	// Unexplained page with no filter lists exactly Unexplained changes,
	// and with reason=clickops exactly ClickOps.
	Unexplained int            `json:"unexplained"`
	ByReason    map[string]int `json:"unexplained_by_reason"`
	ClickOps    int            `json:"clickops"`
	NotListed   V2NotListed    `json:"not_listed"`
	Engine      string         `json:"attribution_engine"`
	Rules       string         `json:"rules_version"`
	// ReadFrom and ReadTo bound what was read inside the window, and
	// ReadSeconds is how long the reads cover, so a page can say "read
	// 17:00 to 23:00 (6 h)" where a share of a long window would round to
	// 0%. Null and 0 when nothing was read.
	ReadFrom    *time.Time `json:"read_from"`
	ReadTo      *time.Time `json:"read_to"`
	ReadSeconds int64      `json:"read_seconds"`
}

// V2NotListed counts the calls that name no resource: they have no rule,
// and are left out of the resource list so real resources stay visible.
type V2NotListed struct {
	Calls   int `json:"calls"`
	Changes int `json:"changes"`
}

func (wi *webIndex) notListed() V2NotListed {
	var n V2NotListed
	for _, r := range wi.resources {
		if !r.Listed {
			n.Calls++
			n.Changes += len(r.Changes)
		}
	}
	return n
}

func (s *Server) apiV2Meta(w http.ResponseWriter, r *http.Request) {
	org, c, wi, ok := s.webScope(w, r)
	if !ok {
		return
	}
	m := V2Meta{Org: org, GeneratedAt: s.opt.Now().UTC(), Partial: !c.bf.Complete, WindowFrom: c.bf.WindowFrom.UTC(),
		WindowTo: c.bf.WindowTo.UTC(), Changes: len(wi.changes), ByReason: map[string]int{}, NotListed: wi.notListed(),
		Engine: c.engine, Rules: s.opt.Rules.NormalizerVersion}
	if len(c.bf.Regions) > 0 {
		rs := c.bf.ReadShare
		m.ReadShare = &rs
	}
	m.ReadFrom, m.ReadTo, m.ReadSeconds = timep(c.bf.ReadFrom), timep(c.bf.ReadTo), c.bf.ReadSeconds
	for _, rr := range wi.resources {
		if rr.Listed {
			m.Resources++
		}
	}
	for _, reason := range unexplained.Reasons {
		m.ByReason[string(reason)] = 0
	}
	for i := range wi.changes {
		ch := &wi.changes[i]
		if len(ch.Reasons) > 0 {
			m.Unexplained++
		}
		for _, reason := range ch.Reasons {
			m.ByReason[string(reason)]++
		}
		if ch.Attribution.ClickOps {
			m.ClickOps++
		}
	}
	if n := len(wi.changes); n > 0 {
		m.NewestAt, m.OldestAt = timep(wi.changes[0].OccurredAt), timep(wi.changes[n-1].OccurredAt)
	}
	writeJSON(w, http.StatusOK, m)
}

// ---- summary ----

// V2Summary is the stat tiles and the changes-over-time chart for the
// active filters.
type V2Summary struct {
	// Resources counts the listed resources the filters keep (with
	// unlisted=1, the calls that name no resource).
	Resources int `json:"resources"`
	// Changes, Unexplained and ClickOps count every change the filters
	// keep, on listed resources and on calls that name no resource alike,
	// so with no filter they equal the frame's totals (meta) and the
	// Unexplained page's. NotListed is the part of them on calls that name
	// no resource.
	Changes     int                `json:"changes"`
	Unexplained int                `json:"unexplained"`
	ClickOps    int                `json:"clickops"`
	NotListed   V2SummaryNotListed `json:"not_listed"`
	// ByReason splits Unexplained by reason (a change can have several),
	// so "nobody linked" and "low confidence" are told apart.
	ByReason map[string]int `json:"unexplained_by_reason"`
	// Bucket is the width of each series point: minute (5 minutes) when
	// the changes span 3 hours or less, hour up to 2 days, day, or week
	// (starting Monday) when they span more than 200 days.
	Bucket string     `json:"bucket"`
	Series []V2Bucket `json:"series"`
}

// V2SummaryNotListed is the part of a summary's totals on calls that name
// no resource, and how many kinds of call they are.
type V2SummaryNotListed struct {
	Calls       int `json:"calls"`
	Changes     int `json:"changes"`
	Unexplained int `json:"unexplained"`
	ClickOps    int `json:"clickops"`
}

// V2Bucket is one point of the changes-over-time chart. Explained and
// unexplained add up to the changes in the bucket.
type V2Bucket struct {
	// Start is the bucket's start in UTC: YYYY-MM-DD for day and week
	// buckets, YYYY-MM-DDTHH:MMZ for hour and minute buckets.
	Start       string `json:"start"`
	Explained   int    `json:"explained"`
	Unexplained int    `json:"unexplained"`
}

func (s *Server) apiV2Summary(w http.ResponseWriter, r *http.Request) {
	_, _, wi, ok := s.webScope(w, r)
	if !ok {
		return
	}
	f := parseWebFilter(r)
	sum := V2Summary{ByReason: map[string]int{}}
	for _, reason := range unexplained.Reasons {
		sum.ByReason[string(reason)] = 0
	}
	var times []time.Time
	var unexpl []bool
	for _, rr := range wi.resources {
		if !f.keepsAnyResource(rr, "") {
			continue
		}
		if rr.Listed == !f.Unlisted {
			sum.Resources++
		}
		kept := 0
		for _, i := range rr.Changes {
			if !f.keepsChange(wi, i) {
				continue
			}
			kept++
			ch := &wi.changes[i]
			u, co := len(ch.Reasons) > 0, ch.Attribution.ClickOps
			sum.Changes++
			if u {
				sum.Unexplained++
			}
			for _, reason := range ch.Reasons {
				sum.ByReason[string(reason)]++
			}
			if co {
				sum.ClickOps++
			}
			if !rr.Listed {
				sum.NotListed.Changes++
				if u {
					sum.NotListed.Unexplained++
				}
				if co {
					sum.NotListed.ClickOps++
				}
			}
			times = append(times, ch.OccurredAt)
			unexpl = append(unexpl, u)
		}
		if !rr.Listed && kept > 0 {
			sum.NotListed.Calls++
		}
	}
	sum.Bucket, sum.Series = series(times, unexpl)
	writeJSON(w, http.StatusOK, sum)
}

// keepsAnyResource is keepsResource over listed resources and calls that
// name no resource alike, unless unlisted=1 asks for those calls alone:
// totals of changes count both, so nothing is left out of them silently.
func (f *webFilter) keepsAnyResource(r *webResource, skip string) bool {
	g := *f
	if !f.Unlisted {
		g.Unlisted = !r.Listed
	}
	return g.keepsResource(r, skip)
}

func dayOf(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}

func weekOf(t time.Time) time.Time {
	d := dayOf(t)
	return d.AddDate(0, 0, -((int(d.Weekday()) + 6) % 7))
}

// Series bucket widths: a short span is drawn in minutes or hours, so six
// hours of changes are not one bar.
const (
	minuteBucket     = 5 * time.Minute
	minuteBucketSpan = 3 * time.Hour
	hourBucketSpan   = 48 * time.Hour
	weekBucketSpan   = 200 * 24 * time.Hour
)

// series buckets changes by minute, hour, day or week, by the span they
// cover, with every bucket between the first and the last present, so gaps
// show as zero changes rather than vanishing.
func series(times []time.Time, unexpl []bool) (string, []V2Bucket) {
	if len(times) == 0 {
		return "day", []V2Bucket{}
	}
	lo, hi := times[0], times[0]
	for _, t := range times {
		if t.Before(lo) {
			lo = t
		}
		if t.After(hi) {
			hi = t
		}
	}
	bucket, of, step, layout := "day", dayOf, func(t time.Time) time.Time { return t.AddDate(0, 0, 1) }, time.DateOnly
	switch span := hi.Sub(lo); {
	case span <= minuteBucketSpan:
		bucket, layout = "minute", "2006-01-02T15:04Z"
		of = func(t time.Time) time.Time { return t.UTC().Truncate(minuteBucket) }
		step = func(t time.Time) time.Time { return t.Add(minuteBucket) }
	case span <= hourBucketSpan:
		bucket, layout = "hour", "2006-01-02T15:04Z"
		of = func(t time.Time) time.Time { return t.UTC().Truncate(time.Hour) }
		step = func(t time.Time) time.Time { return t.Add(time.Hour) }
	case span > weekBucketSpan:
		bucket, of, step = "week", weekOf, func(t time.Time) time.Time { return t.AddDate(0, 0, 7) }
	}
	idx := map[time.Time]int{}
	var out []V2Bucket
	for t := of(lo); !t.After(of(hi)); t = step(t) {
		idx[t] = len(out)
		out = append(out, V2Bucket{Start: t.Format(layout)})
	}
	for i, t := range times {
		b := &out[idx[of(t)]]
		if unexpl[i] {
			b.Unexplained++
		} else {
			b.Explained++
		}
	}
	return bucket, out
}

// ---- resources ----

// V2ResourceList is one page of the resource list.
type V2ResourceList struct {
	Items    []V2Resource `json:"items"`
	Total    int          `json:"total"`
	Page     int          `json:"page"`
	PageSize int          `json:"page_size"`
	Sort     string       `json:"sort"`
	Dir      string       `json:"dir"`
	Facets   V2Facets     `json:"facets"`
	// NotListed counts the calls that name no resource, which the list
	// leaves out unless unlisted=1 asks for them.
	NotListed V2NotListed `json:"not_listed"`
}

// V2Facets are the filter chips' choices with their counts. Each count
// applies every other active filter.
type V2Facets struct {
	Types    []V2Facet `json:"types"`
	Accounts []V2Facet `json:"accounts"`
	Who      []V2Facet `json:"who"`
	Console  int       `json:"console"`
}

func (s *Server) apiV2Resources(w http.ResponseWriter, r *http.Request) {
	_, _, wi, ok := s.webScope(w, r)
	if !ok {
		return
	}
	f := parseWebFilter(r)
	page, err := parsePage(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	kept, sortKey, dir, ok := wi.sortedResources(w, r)
	if !ok {
		return
	}
	out := V2ResourceList{Total: len(kept), Page: page, PageSize: PageSize, Sort: sortKey, Dir: dir,
		Facets: wi.facets(&f), NotListed: wi.notListed(), Items: []V2Resource{}}
	for _, rr := range pageOf(kept, page) {
		out.Items = append(out.Items, wi.resource(rr))
	}
	writeJSON(w, http.StatusOK, out)
}

// sortedResources is every resource the request's filters keep, in the
// order its sort and dir ask for; it writes the error for a bad parameter.
func (wi *webIndex) sortedResources(w http.ResponseWriter, r *http.Request) ([]*webResource, string, string, bool) {
	f := parseWebFilter(r)
	sortKey, dir := r.URL.Query().Get("sort"), r.URL.Query().Get("dir")
	if sortKey == "" {
		sortKey = "last"
	}
	less, ok := resourceSorts[sortKey]
	if !ok {
		writeError(w, http.StatusBadRequest, "sort: must be one of last, name, type, account, region, changes, unexplained")
		return nil, "", "", false
	}
	if dir == "" {
		dir = "desc"
		if sortKey == "name" || sortKey == "type" || sortKey == "account" || sortKey == "region" {
			dir = "asc"
		}
	}
	if dir != "asc" && dir != "desc" {
		writeError(w, http.StatusBadRequest, "dir: must be asc or desc")
		return nil, "", "", false
	}
	var kept []*webResource
	for _, rr := range wi.resources {
		if f.keepsResource(rr, "") {
			kept = append(kept, rr)
		}
	}
	slices.SortStableFunc(kept, func(a, b *webResource) int {
		c := less(a, b)
		if dir == "desc" {
			c = -c
		}
		return cmp.Or(c, -a.LastChanged.Compare(b.LastChanged), cmp.Compare(a.Key, b.Key))
	})
	return kept, sortKey, dir, true
}

func (wi *webIndex) facets(f *webFilter) V2Facets {
	types, typeLabels, accounts, who := map[string]int{}, map[string]string{}, map[string]int{}, map[string]int{}
	out := V2Facets{Types: []V2Facet{}, Accounts: []V2Facet{}, Who: []V2Facet{}}
	for _, rr := range wi.resources {
		if f.keepsResource(rr, "type") {
			types[rr.Type]++
			typeLabels[rr.Type] = rr.TypeLabel
		}
		if f.keepsResource(rr, "account") {
			accounts[rr.Account]++
		}
		if f.keepsResource(rr, "who") {
			for k := range rr.whoKinds {
				who[k]++
			}
		}
		if f.keepsResource(rr, "console") && rr.ClickOps > 0 {
			out.Console++
		}
	}
	for t, n := range types {
		out.Types = append(out.Types, V2Facet{Value: t, Label: typeLabels[t], Count: n})
	}
	for a, n := range accounts {
		out.Accounts = append(out.Accounts, V2Facet{Value: a, Label: a, Count: n})
	}
	byCount := func(a, b V2Facet) int { return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Label, b.Label)) }
	slices.SortFunc(out.Types, byCount)
	slices.SortFunc(out.Accounts, byCount)
	for _, k := range WhoKinds {
		out.Who = append(out.Who, V2Facet{Value: k, Label: whoLabels[k], Count: who[k]})
	}
	return out
}

func (s *Server) webResource(w http.ResponseWriter, r *http.Request) (string, *webIndex, *webResource, bool) {
	org, _, wi, ok := s.webScope(w, r)
	if !ok {
		return "", nil, nil, false
	}
	rr := wi.byID[r.PathValue("id")]
	if rr == nil {
		writeError(w, http.StatusNotFound, "not found")
		return "", nil, nil, false
	}
	return org, wi, rr, true
}

// V2ResourceDetail is the resource page header.
type V2ResourceDetail struct {
	V2Resource
	// CoveredFrom is the start of the earliest log coverage of the
	// resource's streams: nothing before it was read. Null when not known.
	CoveredFrom *time.Time `json:"covered_from"`
}

func (s *Server) apiV2Resource(w http.ResponseWriter, r *http.Request) {
	org, wi, rr, ok := s.webResource(w, r)
	if !ok {
		return
	}
	d := V2ResourceDetail{V2Resource: wi.resource(rr)}
	ents, err := s.entityViews(r.Context(), org, wi, rr)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	for _, e := range ents {
		if e.CoveredFrom != nil && (d.CoveredFrom == nil || e.CoveredFrom.Before(*d.CoveredFrom)) {
			t := e.CoveredFrom.UTC()
			d.CoveredFrom = &t
		}
	}
	writeJSON(w, http.StatusOK, d)
}

// entityViews derives the timelines of a resource's subjects (usually one),
// for before values and coverage.
func (s *Server) entityViews(ctx context.Context, org string, wi *webIndex, rr *webResource) ([]*view.Entity, error) {
	st, _ := s.opt.Source.Current()
	ivs, err := st.Coverage(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("server: %w", err)
	}
	cov := view.NewCoverage(ivs)
	seen := map[string]bool{}
	var out []*view.Entity
	for _, i := range rr.Changes {
		subj := wi.changes[i].Subject
		if seen[subj] {
			continue
		}
		seen[subj] = true
		rows, err := st.EntityRows(ctx, org, subj)
		if err != nil {
			return nil, fmt.Errorf("server: %w", err)
		}
		out = append(out, view.Build(org, subj, rows, cov, s.opt.Rules, nil))
	}
	return out, nil
}

// ---- timeline ----

// V2Value is one changed value of a timeline entry.
type V2Value struct {
	Path string `json:"path"`
	Op   string `json:"op"`
	// After is the new value; null with after_known false when the log does
	// not carry it. For a secret it is a hint, never the value.
	After      json.RawMessage `json:"after"`
	AfterKnown bool            `json:"after_known"`
	Secret     bool            `json:"secret"`
	// Before is null on creates, deletes and whole-resource paths.
	Before *V2Before `json:"before"`
}

// V2Before is the value before a change, as far as the log shows it.
type V2Before struct {
	// State is known, not_in_log, lifetime_start, coverage_gap or
	// order_ambiguous (view.Before reasons).
	State string          `json:"state"`
	Value json.RawMessage `json:"value"`
	// Default describes a service default a create left, when known.
	Default *string `json:"default"`
}

// V2Identity is the AWS identity a record names.
type V2Identity struct {
	Text           string  `json:"text"`
	Kind           string  `json:"kind"`
	Key            *string `json:"key"`
	CallerARN      *string `json:"caller_arn"`
	RoleARN        *string `json:"role_arn"`
	SourceIdentity *string `json:"source_identity"`
	InvokedBy      *string `json:"invoked_by"`
}

// V2Entry is one change on a resource's timeline.
type V2Entry struct {
	EventID            string     `json:"event_id"`
	OccurredAt         time.Time  `json:"occurred_at"`
	Action             string     `json:"action"`
	Call               string     `json:"call"`
	Sentence           string     `json:"sentence"`
	What               string     `json:"what"`
	Who                V2Who      `json:"who"`
	Identity           V2Identity `json:"identity"`
	Path               string     `json:"path"`
	ClickOps           bool       `json:"clickops"`
	ClickOpsConfidence *string    `json:"clickops_confidence"`
	Reasons            []string   `json:"reasons"`
	Why                []string   `json:"why"`
	Evidence           []string   `json:"evidence"`
	Via                []string   `json:"via"`
	Values             []V2Value  `json:"values"`
	Flags              []string   `json:"flags"`
	ManagedInCode      string     `json:"managed_in_code"`
	PlannedInCode      string     `json:"planned_in_code"`
	CodeAddress        *string    `json:"code_address"`
	// RawURL is the API path of the stored CloudTrail record behind the
	// change.
	RawURL string `json:"raw_url"`
}

// V2Timeline is a resource's changes, newest first, optionally narrowed by a
// graph node (who, identity or call).
type V2Timeline struct {
	Entries []V2Entry `json:"entries"`
	// Total counts every change of the resource; Matched those the node
	// filter keeps.
	Total   int `json:"total"`
	Matched int `json:"matched"`
}

func identityOf(c *unexplained.Change) V2Identity {
	a := &c.Actor
	return V2Identity{Text: unexplained.IdentityText(a), Kind: a.IdentityKind, Key: strp(a.Identity), CallerARN: strp(a.CallerARN),
		RoleARN: strp(a.RoleARN), SourceIdentity: strp(a.SourceIdentity), InvokedBy: strp(a.InvokedBy)}
}

// identityKeyOf is the graph's identity of a change: the principal key, else
// the caller ARN, else the record's identity.
func identityKeyOf(c *unexplained.Change) string {
	return cmp.Or(c.Actor.Identity, c.Actor.CallerARN, c.Actor.SourceIdentity, "unknown")
}

func (s *Server) apiV2Timeline(w http.ResponseWriter, r *http.Request) {
	org, wi, rr, ok := s.webResource(w, r)
	if !ok {
		return
	}
	v := r.URL.Query()
	whoF, idF, callF := v.Get("who"), v.Get("identity"), v.Get("call")
	ents, err := s.entityViews(r.Context(), org, wi, rr)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, err)
		return
	}
	// The derived view of each stored row, by event and subject.
	// One event can change several subjects, so rows are found by event
	// and subject, never by event alone.
	rows := map[[2]string]*view.RowView{}
	for _, e := range ents {
		for i := range e.Rows {
			rv := &e.Rows[i]
			rows[[2]string{rv.Row.SourceEventID, rv.Row.Subject}] = rv
		}
	}
	out := V2Timeline{Total: len(rr.Changes), Entries: []V2Entry{}}
	for _, i := range rr.Changes {
		c := &wi.changes[i]
		if whoF != "" && whoLabel(c) != whoF || idF != "" && identityKeyOf(c) != idF || callF != "" && c.SourceAction != callF {
			continue
		}
		out.Matched++
		e := V2Entry{EventID: c.ID, OccurredAt: c.OccurredAt.UTC(), Action: c.Action, Call: c.SourceAction,
			Sentence: c.Text.Sentence, What: c.Text.What, Who: whoOf(c), Identity: identityOf(c), Path: c.Path,
			ClickOps: c.Attribution.ClickOps, ClickOpsConfidence: strp(c.Attribution.ClickOpsConfidence),
			Reasons: []string{}, Why: c.Text.Why, Evidence: c.Attribution.Evidence, Via: c.Attribution.Via,
			Values: []V2Value{}, Flags: []string{}, ManagedInCode: c.Attribution.ManagedInCode,
			PlannedInCode: c.Attribution.PlannedInCode, CodeAddress: strp(c.Attribution.CodeAddress),
			RawURL: "/sec/change/events/" + c.ID + "/raw"}
		for _, reason := range c.Reasons {
			e.Reasons = append(e.Reasons, string(reason))
		}
		if e.Why == nil {
			e.Why = []string{}
		}
		if e.Evidence == nil {
			e.Evidence = []string{}
		}
		if e.Via == nil {
			e.Via = []string{}
		}
		if rv := rows[[2]string{c.ID, c.Subject}]; rv != nil {
			if rv.Flags != nil {
				e.Flags = rv.Flags
			}
			for _, cv := range rv.Changes {
				e.Values = append(e.Values, valueOf(cv, c.Subject, rows))
			}
		}
		out.Entries = append(out.Entries, e)
	}
	writeJSON(w, http.StatusOK, out)
}

var jsonNull = json.RawMessage("null")

func valueOf(cv view.ChangedView, subject string, rows map[[2]string]*view.RowView) V2Value {
	v := V2Value{Path: cv.Path, Op: cmp.Or(cv.Op, "set"), After: jsonNull, AfterKnown: cv.AfterKnown, Secret: cv.Secret}
	if cv.AfterKnown && len(cv.After) > 0 {
		v.After = cv.After
	}
	if b := cv.Before; b != nil {
		v.Before = &V2Before{State: b.Reason, Value: jsonNull, Default: strp(b.Default)}
		if b.Known && b.From != "" {
			if from := rows[[2]string{b.From, subject}]; from != nil {
				for _, fc := range from.Row.Changed {
					if fc.Path == cv.Path && fc.AfterKnown && len(fc.After) > 0 {
						v.Before.Value = fc.After
					}
				}
			}
		}
	}
	return v
}

// ---- graph ----

// V2GraphNode is one node of a resource's graph. Filter names the timeline
// query parameter and value that narrow the timeline to the node; it is
// null for the resource itself and for "+N more" nodes, whose Hidden lists
// what they fold.
type V2GraphNode struct {
	ID          string        `json:"id"`
	Column      string        `json:"column"`
	Label       string        `json:"label"`
	Kind        string        `json:"kind"`
	Count       int           `json:"count"`
	Unexplained int           `json:"unexplained"`
	Filter      *V2NodeFilter `json:"filter"`
	Hidden      []string      `json:"hidden"`
}

// V2NodeFilter is a timeline filter.
type V2NodeFilter struct {
	Param string `json:"param"`
	Value string `json:"value"`
}

// V2GraphEdge is one link, with how many changes took it.
type V2GraphEdge struct {
	Source string `json:"source"`
	Target string `json:"target"`
	Count  int    `json:"count"`
}

// V2Graph shows how changes reached a resource: who, the AWS identity they
// used, the API call, the resource.
type V2Graph struct {
	Columns []string      `json:"columns"`
	Nodes   []V2GraphNode `json:"nodes"`
	Edges   []V2GraphEdge `json:"edges"`
}

func (s *Server) apiV2Graph(w http.ResponseWriter, r *http.Request) {
	_, wi, rr, ok := s.webResource(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, buildGraph(wi, rr))
}

type graphKey struct{ column, value string }

func buildGraph(wi *webIndex, rr *webResource) V2Graph {
	type nodeAgg struct {
		label, kind string
		count, unex int
	}
	nodes := map[graphKey]*nodeAgg{}
	edges := map[[2]graphKey]int{}
	resKey := graphKey{"resource", rr.Key}
	add := func(k graphKey, label, kind string, unex bool) {
		n := nodes[k]
		if n == nil {
			n = &nodeAgg{label: label, kind: kind}
			nodes[k] = n
		}
		n.count++
		if unex {
			n.unex++
		}
	}
	for _, i := range rr.Changes {
		c := &wi.changes[i]
		u := len(c.Reasons) > 0
		who := graphKey{"who", whoLabel(c)}
		id := graphKey{"identity", identityKeyOf(c)}
		call := graphKey{"call", c.SourceAction}
		add(who, who.value, wi.who[i], u)
		idLabel := unexplained.ShortName(id.value)
		if c.Actor.RoleARN != "" && c.Actor.Identity == c.Actor.RoleARN {
			idLabel = unexplained.RoleName(c.Actor.RoleARN)
		}
		add(id, idLabel, cmp.Or(c.Actor.IdentityKind, "unknown"), u)
		add(call, call.value, c.Action, u)
		add(resKey, rr.Name, rr.Type, u)
		edges[[2]graphKey{who, id}]++
		edges[[2]graphKey{id, call}]++
		edges[[2]graphKey{call, resKey}]++
	}
	cols := []string{"who", "identity", "call", "resource"}
	params := map[string]string{"who": "who", "identity": "identity", "call": "call"}
	// Keep the busiest nodes of each column; fold the rest into "+N more".
	folded := map[graphKey]graphKey{}
	g := V2Graph{Columns: cols, Nodes: []V2GraphNode{}, Edges: []V2GraphEdge{}}
	for _, col := range cols {
		var keys []graphKey
		for k := range nodes {
			if k.column == col {
				keys = append(keys, k)
			}
		}
		slices.SortFunc(keys, func(a, b graphKey) int {
			return cmp.Or(cmp.Compare(nodes[b].count, nodes[a].count), cmp.Compare(a.value, b.value))
		})
		var more *V2GraphNode
		for n, k := range keys {
			agg := nodes[k]
			if n < GraphTopPerColumn {
				node := V2GraphNode{ID: col + ":" + k.value, Column: col, Label: agg.label, Kind: agg.kind, Count: agg.count,
					Unexplained: agg.unex, Hidden: []string{}}
				if p, ok := params[col]; ok {
					node.Filter = &V2NodeFilter{Param: p, Value: k.value}
				}
				g.Nodes = append(g.Nodes, node)
				folded[k] = k
				continue
			}
			if more == nil {
				more = &V2GraphNode{ID: col + ":+more", Column: col, Kind: "more", Hidden: []string{}}
			}
			more.Count += agg.count
			more.Unexplained += agg.unex
			more.Hidden = append(more.Hidden, agg.label)
			folded[k] = graphKey{col, "+more"}
		}
		if more != nil {
			more.Label = fmt.Sprintf("+%d more", len(more.Hidden))
			g.Nodes = append(g.Nodes, *more)
		}
	}
	merged := map[[2]string]int{}
	for e, n := range edges {
		a, b := folded[e[0]], folded[e[1]]
		merged[[2]string{a.column + ":" + a.value, b.column + ":" + b.value}] += n
	}
	for e, n := range merged {
		g.Edges = append(g.Edges, V2GraphEdge{Source: e[0], Target: e[1], Count: n})
	}
	slices.SortFunc(g.Edges, func(a, b V2GraphEdge) int {
		return cmp.Or(cmp.Compare(a.Source, b.Source), cmp.Compare(a.Target, b.Target))
	})
	return g
}

// ---- search ----

// V2SearchHit is one resource found by search.
type V2SearchHit struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	Type      string  `json:"type"`
	TypeLabel string  `json:"type_label"`
	Account   string  `json:"account"`
	ARN       *string `json:"arn"`
}

// V2Search is what the header search offers: resources matching the text,
// and resource types as one-click filters.
type V2Search struct {
	Query     string        `json:"query"`
	Resources []V2SearchHit `json:"resources"`
	Types     []V2Facet     `json:"types"`
}

// SearchLimit caps the resources a search returns.
const SearchLimit = 10

func (s *Server) apiV2Search(w http.ResponseWriter, r *http.Request) {
	_, _, wi, ok := s.webScope(w, r)
	if !ok {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	lq := strings.ToLower(q)
	out := V2Search{Query: q, Resources: []V2SearchHit{}, Types: []V2Facet{}}
	types, labels := map[string]int{}, map[string]string{}
	type hit struct {
		r     *webResource
		score int
	}
	var hits []hit
	for _, rr := range wi.resources {
		if !rr.Listed {
			continue
		}
		if lq == "" || strings.Contains(strings.ToLower(rr.TypeLabel), lq) || strings.Contains(rr.Type, lq) {
			types[rr.Type]++
			labels[rr.Type] = rr.TypeLabel
		}
		if lq == "" {
			continue
		}
		name, arn := strings.ToLower(rr.Name), strings.ToLower(rr.ARN)
		score := 0
		switch {
		case name == lq:
			score = 4
		case strings.HasPrefix(name, lq):
			score = 3
		case strings.Contains(name, lq):
			score = 2
		case strings.Contains(arn, lq) || strings.Contains(strings.ToLower(rr.Subject), lq):
			score = 1
		}
		if score > 0 {
			hits = append(hits, hit{rr, score})
		}
	}
	slices.SortStableFunc(hits, func(a, b hit) int {
		return cmp.Or(cmp.Compare(b.score, a.score), b.r.LastChanged.Compare(a.r.LastChanged))
	})
	for _, h := range hits[:min(len(hits), SearchLimit)] {
		out.Resources = append(out.Resources, V2SearchHit{ID: h.r.ID, Name: h.r.Name, Type: h.r.Type, TypeLabel: h.r.TypeLabel,
			Account: h.r.Account, ARN: strp(h.r.ARN)})
	}
	for t, n := range types {
		out.Types = append(out.Types, V2Facet{Value: t, Label: labels[t], Count: n})
	}
	slices.SortFunc(out.Types, func(a, b V2Facet) int { return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Label, b.Label)) })
	out.Types = out.Types[:min(len(out.Types), 8)]
	writeJSON(w, http.StatusOK, out)
}

// ---- unexplained ----

// V2UnexplainedItem is one unexplained change, with why it is on the list.
type V2UnexplainedItem struct {
	EventID      string    `json:"event_id"`
	ResourceID   string    `json:"resource_id"`
	ResourceName string    `json:"resource_name"`
	Type         string    `json:"type"`
	TypeLabel    string    `json:"type_label"`
	Account      string    `json:"account"`
	Region       *string   `json:"region"`
	OccurredAt   time.Time `json:"occurred_at"`
	Action       string    `json:"action"`
	Call         string    `json:"call"`
	Who          V2Who     `json:"who"`
	Reasons      []string  `json:"reasons"`
	// Why is one short sentence per reason.
	Why      []string `json:"why"`
	Sentence string   `json:"sentence"`
	Listed   bool     `json:"listed"`
}

// V2Unexplained is one page of unexplained changes, newest first.
type V2Unexplained struct {
	Items    []V2UnexplainedItem `json:"items"`
	Total    int                 `json:"total"`
	Page     int                 `json:"page"`
	PageSize int                 `json:"page_size"`
	// Reasons counts the changes each reason chip would give, with the
	// other filters applied.
	Reasons map[string]int `json:"reasons"`
	// NotListed counts how many of the Total changes are on calls that
	// name no resource. They are in Items like every other change; this
	// only says how many of them there are.
	NotListed int `json:"not_listed"`
}

func (s *Server) apiV2Unexplained(w http.ResponseWriter, r *http.Request) {
	_, _, wi, ok := s.webScope(w, r)
	if !ok {
		return
	}
	f := parseWebFilter(r)
	page, err := parsePage(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var reason unexplained.Reason
	if raw := r.URL.Query().Get("reason"); raw != "" {
		var ok bool
		if reason, ok = unexplained.ParseReason(raw); !ok {
			writeError(w, http.StatusBadRequest, "reason: must be one of clickops, unattributed, low_confidence")
			return
		}
	}
	out := V2Unexplained{Page: page, PageSize: PageSize, Reasons: map[string]int{}, Items: []V2UnexplainedItem{}}
	for _, rs := range unexplained.Reasons {
		out.Reasons[string(rs)] = 0
	}
	resOf := map[int]*webResource{}
	for _, rr := range wi.resources {
		for _, i := range rr.Changes {
			resOf[i] = rr
		}
	}
	var kept []int
	for i := range wi.changes {
		c := &wi.changes[i]
		if len(c.Reasons) == 0 {
			continue
		}
		rr := resOf[i]
		// Every unexplained change is listed here, whether or not its call
		// names a resource: a change the page leaves out is one nobody
		// reviews. unlisted=1 narrows to the calls that name no resource.
		if !f.keepsAnyResource(rr, "who") || !f.keepsChange(wi, i) {
			continue
		}
		if reason == "" || slices.Contains(c.Reasons, reason) {
			if !rr.Listed {
				out.NotListed++
			}
		}
		for _, rs := range c.Reasons {
			out.Reasons[string(rs)]++
		}
		if reason != "" && !slices.Contains(c.Reasons, reason) {
			continue
		}
		kept = append(kept, i)
	}
	out.Total = len(kept)
	for _, i := range pageOf(kept, page) {
		c := &wi.changes[i]
		rr := resOf[i]
		it := V2UnexplainedItem{EventID: c.ID, ResourceID: rr.ID, ResourceName: rr.Name, Type: rr.Type, TypeLabel: rr.TypeLabel,
			Account: c.Account, Region: strp(c.Region), OccurredAt: c.OccurredAt.UTC(), Action: c.Action, Call: c.SourceAction,
			Who: whoOf(c), Reasons: []string{}, Why: c.Text.Why, Sentence: c.Text.Sentence, Listed: rr.Listed}
		for _, rs := range c.Reasons {
			it.Reasons = append(it.Reasons, string(rs))
		}
		if it.Why == nil {
			it.Why = []string{}
		}
		out.Items = append(out.Items, it)
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- facet values ----

// FacetLimit is how many values a facet answer lists by default; MaxFacetLimit
// caps the limit parameter. A filter dropdown never loads every value of a
// facet with thousands of them: it asks again as the user types.
const (
	FacetLimit    = 50
	MaxFacetLimit = 200
)

// V2FacetValues is one filter's values, with the counts each would give
// under every other active filter.
type V2FacetValues struct {
	Facet string `json:"facet"`
	Query string `json:"query"`
	// Values are the values whose label or value holds the query, case
	// ignored, most resources first, at most limit of them.
	Values []V2Facet `json:"values"`
	// Matched counts every value that holds the query; All every value.
	Matched int `json:"matched"`
	All     int `json:"all"`
	// Selected are the values the request's own filter selects, with their
	// counts, whether or not they are in Values, so a dropdown can pin them.
	Selected []V2Facet `json:"selected"`
}

// facetCounts counts resources per value of one facet (type, account, who),
// applying every other filter.
func (wi *webIndex) facetCounts(f *webFilter, name string) map[string]*V2Facet {
	out := map[string]*V2Facet{}
	add := func(v, label string) {
		if out[v] == nil {
			out[v] = &V2Facet{Value: v, Label: label}
		}
		out[v].Count++
	}
	if name == "who" {
		for _, k := range WhoKinds {
			out[k] = &V2Facet{Value: k, Label: whoLabels[k]}
		}
	}
	for _, rr := range wi.resources {
		if !f.keepsResource(rr, name) {
			continue
		}
		switch name {
		case "type":
			add(rr.Type, rr.TypeLabel)
		case "account":
			add(rr.Account, rr.Account)
		case "who":
			for k := range rr.whoKinds {
				add(k, whoLabels[k])
			}
		}
	}
	return out
}

func (s *Server) apiV2Facet(w http.ResponseWriter, r *http.Request) {
	_, _, wi, ok := s.webScope(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if name != "type" && name != "account" && name != "who" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	limit := FacetLimit
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > MaxFacetLimit {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("limit: must be a whole number from 1 to %d", MaxFacetLimit))
			return
		}
		limit = n
	}
	f := parseWebFilter(r)
	q := strings.TrimSpace(r.URL.Query().Get("fq"))
	lq := strings.ToLower(q)
	counts := wi.facetCounts(&f, name)
	out := V2FacetValues{Facet: name, Query: q, Values: []V2Facet{}, Selected: []V2Facet{}, All: len(counts)}
	var matched []V2Facet
	for _, v := range counts {
		if lq == "" || strings.Contains(strings.ToLower(v.Label), lq) || strings.Contains(strings.ToLower(v.Value), lq) {
			matched = append(matched, *v)
		}
	}
	slices.SortFunc(matched, func(a, b V2Facet) int { return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Label, b.Label)) })
	out.Matched = len(matched)
	out.Values = append(out.Values, matched[:min(len(matched), limit)]...)
	var sel []string
	switch name {
	case "type":
		sel = f.Types
	case "account":
		sel = f.Accounts
	case "who":
		sel = f.Who
	}
	for _, v := range sel {
		if c := counts[v]; c != nil {
			out.Selected = append(out.Selected, *c)
		} else {
			// Selected but matching nothing under the other filters: shown
			// with a count of 0, which is known, not unknown.
			label := v
			switch name {
			case "type":
				if l, ok := wi.typeLabels[v]; ok {
					label = l
				}
			case "who":
				if l, ok := whoLabels[v]; ok {
					label = l
				}
			}
			out.Selected = append(out.Selected, V2Facet{Value: v, Label: label})
		}
	}
	writeJSON(w, http.StatusOK, out)
}
