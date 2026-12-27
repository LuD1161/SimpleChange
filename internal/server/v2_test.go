package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

var updateV2 = flag.Bool("update-v2", false, "rewrite web/src/api/testdata from the server's answers")

// addRow stores one synthetic row in org-a.
func addRow(t testing.TB, st *store.Memory, r timeline.Row) {
	t.Helper()
	r.OrgID = "org-a"
	r.Source, r.EventClass = timeline.SourceCloudTrail, "management"
	if r.SourceTenant == "" {
		r.SourceTenant = "111111111111"
	}
	r.Outcome, r.NormalizerVersion = timeline.OutcomeSuccess, "aws.cloudtrail/v1"
	if r.SourceRegion == "" {
		r.SourceRegion = "us-east-1"
	}
	if r.EntityKey == "" {
		r.EntityKey = "aws:" + r.Subject
	}
	if _, err := st.ReplaceEvent(context.Background(), r.EventKey(), r.NormalizerVersion, []timeline.Row{r}); err != nil {
		t.Fatal(err)
	}
}

// noRuleSubject is the subject of a call with no rule that names no resource.
const noRuleSubject = "arn:aws:" + rules.NoRuleNamespace + ":us-east-1:111111111111:no-rule/example.amazonaws.com/StartThing"

// v2Store is the fixtures plus: two calls with no rule that name no
// resource, one with no rule that names a resource, and a parameter changed
// by twelve IAM users (more than a graph column shows).
func v2Store(t testing.TB) *store.Memory {
	t.Helper()
	st := loadFixtures(t, mustRules(t))
	at := time.Date(2026, 10, 20, 9, 0, 0, 0, time.UTC)
	for i := range 2 {
		addRow(t, st, timeline.Row{Subject: noRuleSubject, EntityType: rules.NoRuleEntityType, SourceEventID: fmt.Sprintf("nr-%d", i),
			OccurredAt: at.Add(time.Duration(i) * time.Minute), Action: "update", SourceAction: "StartThing",
			Actor: timeline.Actor{SourceIdentity: "arn:aws:iam::111111111111:user/alice", Type: "IAMUser"}})
	}
	addRow(t, st, timeline.Row{Subject: "arn:aws:example:us-east-1:111111111111:widget/w-1", EntityType: rules.NoRuleEntityType,
		SourceEventID: "nr-res", OccurredAt: at, Action: "update", SourceAction: "TuneWidget",
		Actor: timeline.Actor{SourceIdentity: "arn:aws:iam::111111111111:user/alice", Type: "IAMUser"}})
	// The parameter's stream was read from before its first change, so each
	// change's old value is the change before.
	iv := timeline.Interval{Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: "111111111111", Region: "us-east-1", EventClass: "management"},
		From: at.AddDate(0, 0, -7), To: at.AddDate(0, 0, 7), Status: timeline.CoverageBackfilled}
	if err := st.AddCoverage(context.Background(), "org-a", iv); err != nil {
		t.Fatal(err)
	}
	param := manyHands
	for i := range 12 {
		addRow(t, st, timeline.Row{Subject: param, EntityType: "ssm_parameter", SourceEventID: fmt.Sprintf("mh-%02d", i),
			OccurredAt: at.Add(time.Duration(i) * time.Hour), Action: "update", SourceAction: "PutParameter",
			Changed: []timeline.Changed{{Path: "value", After: json.RawMessage(fmt.Sprintf("%q", fmt.Sprint("v", i))), AfterKnown: true}},
			Actor:   timeline.Actor{SourceIdentity: fmt.Sprintf("arn:aws:iam::111111111111:user/user-%02d", i), Type: "IAMUser"}})
	}
	return st
}

func v2Get[T any](t *testing.T, s http.Handler, target string) T {
	t.Helper()
	r := get(t, s, tokenA, target)
	if r.code != http.StatusOK {
		t.Fatalf("%s: %d %s", target, r.code, r.body)
	}
	return decode[T](t, r)
}

// manyHands is the parameter twelve users changed.
const manyHands = "arn:aws:ssm:us-east-1:111111111111:parameter/app/many-hands"

var manyHandsID = resourceID("aws:" + manyHands)

func TestV2Meta(t *testing.T) {
	s := newServer(t, v2Store(t), nil)
	m := v2Get[V2Meta](t, s, "/api/v2/meta")
	if m.Org != "org-a" || m.Changes == 0 || m.Resources == 0 || m.NotListed.Calls != 1 || m.NotListed.Changes != 2 {
		t.Errorf("meta %+v", m)
	}
	sum := 0
	for _, n := range m.ByReason {
		sum += n
	}
	if m.Unexplained == 0 || sum < m.Unexplained || len(m.ByReason) != 3 {
		t.Errorf("unexplained %d by reason %v", m.Unexplained, m.ByReason)
	}
	// One week of one region was read: the read is partial.
	if !m.Partial || m.ReadShare == nil || *m.ReadShare <= 0 || *m.ReadShare >= 1 || m.NewestAt == nil || m.OldestAt == nil || m.NewestAt.Before(*m.OldestAt) {
		t.Errorf("progress %+v", m)
	}
	if r := get(t, s, "", "/api/v2/meta"); r.code != http.StatusUnauthorized {
		t.Errorf("no token: %d", r.code)
	}
	// With nothing read, how much was read is unknown: null, not zero.
	empty := newServer(t, store.NewMemory(), func(o *Options) { o.Auth = SingleOrg("org-a") })
	if m := v2Get[V2Meta](t, empty, "/api/v2/meta"); m.NewestAt != nil || m.OldestAt != nil || m.Changes != 0 || m.ReadShare != nil {
		t.Errorf("empty meta %+v", m)
	}
}

func TestV2Summary(t *testing.T) {
	s := newServer(t, v2Store(t), nil)
	all := v2Get[V2Summary](t, s, "/api/v2/summary")
	explained, unexpl := 0, 0
	for _, b := range all.Series {
		explained += b.Explained
		unexpl += b.Unexplained
	}
	if explained+unexpl != all.Changes || unexpl != all.Unexplained || all.Bucket != "day" || len(all.Series) == 0 {
		t.Errorf("series does not add up: %+v", all)
	}
	// Every day between the first and the last is present.
	for i := 1; i < len(all.Series); i++ {
		a, _ := time.Parse(time.DateOnly, all.Series[i-1].Start)
		b, _ := time.Parse(time.DateOnly, all.Series[i].Start)
		if b.Sub(a) != 24*time.Hour {
			t.Fatalf("gap between %s and %s", all.Series[i-1].Start, all.Series[i].Start)
		}
	}
	ssm := v2Get[V2Summary](t, s, "/api/v2/summary?type=ssm_parameter")
	if ssm.Changes >= all.Changes || ssm.Changes < 12 {
		t.Errorf("type filter: %d of %d", ssm.Changes, all.Changes)
	}
	console := v2Get[V2Summary](t, s, "/api/v2/summary?console=1")
	if console.Changes != console.ClickOps || console.ClickOps != all.ClickOps || console.ClickOps == 0 {
		t.Errorf("console filter %+v, all %+v", console, all)
	}
	if b, s := series(nil, nil); b != "day" || len(s) != 0 {
		t.Errorf("empty series %s %v", b, s)
	}
	long := []time.Time{time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	if b, s := series(long, []bool{false, true}); b != "week" || s[0].Start != "2024-12-30" || s[len(s)-1].Unexplained != 1 {
		t.Errorf("long series %s %v", b, s[0])
	}
	// Six hours are drawn by the hour, not as one bar, and every hour
	// between the first and the last is present.
	t0 := time.Date(2026, 12, 16, 17, 10, 0, 0, time.UTC)
	six := []time.Time{t0, t0.Add(2 * time.Hour), t0.Add(5*time.Hour + 40*time.Minute)}
	if b, s := series(six, []bool{false, true, false}); b != "hour" || len(s) != 6 || s[0].Start != "2026-12-16T17:00Z" ||
		s[5].Start != "2026-12-16T22:00Z" || s[2].Unexplained != 1 || s[5].Explained != 1 {
		t.Errorf("six-hour series %s %v", b, s)
	}
	// Under three hours, five-minute buckets.
	short := []time.Time{t0, t0.Add(12 * time.Minute)}
	if b, s := series(short, []bool{false, false}); b != "minute" || len(s) != 3 || s[0].Start != "2026-12-16T17:10Z" || s[2].Explained != 1 {
		t.Errorf("short series %s %v", b, s)
	}
	// Two days and a bit are drawn by the day.
	if b, _ := series([]time.Time{t0, t0.Add(49 * time.Hour)}, []bool{false, false}); b != "day" {
		t.Errorf("49-hour series by %s", b)
	}
}

func TestV2Resources(t *testing.T) {
	s := newServer(t, v2Store(t), nil)
	l := v2Get[V2ResourceList](t, s, "/api/v2/resources")
	if l.Total == 0 || l.Page != 1 || l.PageSize != PageSize || l.Sort != "last" || l.Dir != "desc" || l.NotListed.Calls != 1 {
		t.Fatalf("list %+v", l)
	}
	for i, r := range l.Items {
		if !r.Listed || r.Subject == noRuleSubject {
			t.Errorf("a call that names no resource is listed: %+v", r)
		}
		if i > 0 && r.LastChanged.After(l.Items[i-1].LastChanged) {
			t.Errorf("not newest first at %d", i)
		}
		if r.LastWho.Confidence == "" || (r.LastWho.Kind == WhoNobody) != (r.LastWho.ActorID == nil) {
			t.Errorf("who %+v", r.LastWho)
		}
	}
	// The resource a no-rule call names is listed, typed from its ARN.
	if !slices.ContainsFunc(l.Items, func(r V2Resource) bool { return r.Type == noRuleTypePrefix+"example:widget" }) {
		t.Error("the no-rule widget is missing")
	}
	un := v2Get[V2ResourceList](t, s, "/api/v2/resources?unlisted=1")
	if un.Total != 1 || un.Items[0].Listed || un.Items[0].Name != "StartThing" || un.Items[0].Changes != 2 || un.Items[0].ARN != nil {
		t.Errorf("unlisted %+v", un)
	}
	// Facets count resources with every other filter applied.
	types := 0
	for _, f := range l.Facets.Types {
		types += f.Count
	}
	if types != l.Total || len(l.Facets.Who) != len(WhoKinds) || l.Facets.Console == 0 {
		t.Errorf("facets %+v (total %d)", l.Facets, l.Total)
	}
	f := v2Get[V2ResourceList](t, s, "/api/v2/resources?type=ssm_parameter")
	if f.Total == 0 || f.Total >= l.Total || len(f.Facets.Types) != len(l.Facets.Types) {
		t.Errorf("type filter keeps the type facet whole: %d types, %d of %d", len(f.Facets.Types), f.Total, l.Total)
	}
	for _, r := range f.Items {
		if r.Type != "ssm_parameter" {
			t.Errorf("type filter let %s through", r.Type)
		}
	}
	nobody := v2Get[V2ResourceList](t, s, "/api/v2/resources?who=nobody")
	if nobody.Total == 0 || nobody.Total >= l.Total {
		t.Errorf("who filter: %d of %d", nobody.Total, l.Total)
	}
	// Multi-value filters keep a resource matching any of their values.
	persons := v2Get[V2ResourceList](t, s, "/api/v2/resources?who=person")
	both := v2Get[V2ResourceList](t, s, "/api/v2/resources?who=person,nobody&account=111111111111&account=999999999999")
	if both.Total < max(persons.Total, nobody.Total) || both.Total > persons.Total+nobody.Total {
		t.Errorf("who=person,nobody gives %d (person %d, nobody %d)", both.Total, persons.Total, nobody.Total)
	}
	q := v2Get[V2ResourceList](t, s, "/api/v2/resources?q=many-hands")
	if q.Total != 1 || q.Items[0].Changes != 12 {
		t.Errorf("q filter %+v", q.Items)
	}
	byName := v2Get[V2ResourceList](t, s, "/api/v2/resources?sort=name")
	if byName.Dir != "asc" || !slices.IsSortedFunc(byName.Items, func(a, b V2Resource) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	}) {
		t.Error("sort=name is not ascending")
	}
	byChanges := v2Get[V2ResourceList](t, s, "/api/v2/resources?sort=changes&dir=desc")
	if byChanges.Items[0].Changes != 12 {
		t.Errorf("sort=changes: first has %d", byChanges.Items[0].Changes)
	}
	past := v2Get[V2ResourceList](t, s, "/api/v2/resources?page=99")
	if len(past.Items) != 0 || past.Items == nil || past.Total != l.Total {
		t.Errorf("page past the end %+v", past)
	}
	for _, bad := range []string{"sort=size", "dir=up", "page=0", "page=x"} {
		if r := get(t, s, tokenA, "/api/v2/resources?"+bad); r.code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, r.code)
		}
	}
}

func TestV2ResourcesPaging(t *testing.T) {
	st := store.NewMemory()
	at := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	for i := range PageSize + 7 {
		subj := fmt.Sprintf("arn:aws:s3:::bucket-%03d", i)
		addRow(t, st, timeline.Row{Subject: subj, EntityType: "s3_bucket", SourceEventID: fmt.Sprint("b", i),
			OccurredAt: at.Add(time.Duration(i) * time.Minute), Action: "create", SourceAction: "CreateBucket",
			Actor: timeline.Actor{SourceIdentity: "arn:aws:iam::111111111111:user/alice", Type: "IAMUser"}})
	}
	s := newServer(t, st, nil)
	p1 := v2Get[V2ResourceList](t, s, "/api/v2/resources")
	p2 := v2Get[V2ResourceList](t, s, "/api/v2/resources?page=2")
	if len(p1.Items) != PageSize || len(p2.Items) != 7 || p1.Total != PageSize+7 || p1.Items[0].Name != "bucket-056" || p2.Items[6].Name != "bucket-000" {
		t.Errorf("pages: %d, %d", len(p1.Items), len(p2.Items))
	}
}

func TestV2ResourceAndTimeline(t *testing.T) {
	s := newServer(t, v2Store(t), nil)
	param := manyHands
	d := v2Get[V2ResourceDetail](t, s, "/api/v2/resources/"+manyHandsID)
	if d.Subject != param || d.Changes != 12 || d.ARN == nil || *d.ARN != param || d.Region == nil {
		t.Errorf("detail %+v", d)
	}
	tl := v2Get[V2Timeline](t, s, "/api/v2/resources/"+manyHandsID+"/timeline")
	if tl.Total != 12 || tl.Matched != 12 || len(tl.Entries) != 12 {
		t.Fatalf("timeline %d/%d", tl.Matched, tl.Total)
	}
	newest := tl.Entries[0]
	if newest.EventID != "mh-11" || newest.Sentence == "" || newest.RawURL != "/sec/change/events/mh-11/raw" || len(newest.Values) != 1 {
		t.Errorf("newest %+v", newest)
	}
	// The old value comes from the change before; the first change's old
	// value is not in the log.
	if v := newest.Values[0]; v.Before == nil || v.Before.State != "known" || string(v.Before.Value) != `"v10"` || string(v.After) != `"v11"` {
		t.Errorf("before %+v", newest.Values[0].Before)
	}
	if v := tl.Entries[11].Values[0]; v.Before == nil || v.Before.State == "known" || string(v.Before.Value) != "null" {
		t.Errorf("first before %+v", v.Before)
	}
	one := v2Get[V2Timeline](t, s, "/api/v2/resources/"+manyHandsID+"/timeline?identity="+url.QueryEscape(tl.Entries[3].Identity.Text))
	if one.Total != 12 || one.Matched != 0 {
		t.Errorf("identity text is not a filter key: %d", one.Matched)
	}
	g := v2Get[V2Graph](t, s, "/api/v2/resources/"+manyHandsID+"/graph")
	idNode := g.Nodes[slices.IndexFunc(g.Nodes, func(n V2GraphNode) bool { return n.Column == "identity" && n.Filter != nil })]
	byID := v2Get[V2Timeline](t, s, "/api/v2/resources/"+manyHandsID+"/timeline?"+idNode.Filter.Param+"="+url.QueryEscape(idNode.Filter.Value))
	if byID.Matched != idNode.Count || byID.Total != 12 {
		t.Errorf("node filter: %d entries, node counts %d", byID.Matched, idNode.Count)
	}
	byCall := v2Get[V2Timeline](t, s, "/api/v2/resources/"+manyHandsID+"/timeline?call=PutParameter")
	if byCall.Matched != 12 {
		t.Errorf("call filter %d", byCall.Matched)
	}
	for _, p := range []string{"", "/timeline", "/graph"} {
		if r := get(t, s, tokenA, "/api/v2/resources/nope"+p); r.code != http.StatusNotFound {
			t.Errorf("unknown id%s: %d", p, r.code)
		}
		// Another org's resource is not found, not forbidden.
		if r := get(t, s, tokenB, "/api/v2/resources/"+manyHandsID+p); r.code != http.StatusNotFound {
			t.Errorf("org-b%s: %d", p, r.code)
		}
	}
}

func TestV2Graph(t *testing.T) {
	s := newServer(t, v2Store(t), nil)
	g := v2Get[V2Graph](t, s, "/api/v2/resources/"+manyHandsID+"/graph")
	if !slices.Equal(g.Columns, []string{"who", "identity", "call", "resource"}) {
		t.Errorf("columns %v", g.Columns)
	}
	perCol := map[string]int{}
	ids := map[string]bool{}
	var more *V2GraphNode
	for i, n := range g.Nodes {
		perCol[n.Column]++
		ids[n.ID] = true
		if n.Kind == "more" && n.Column == "identity" {
			more = &g.Nodes[i]
		}
	}
	// Twelve identities: ten shown, two folded into "+2 more".
	if perCol["identity"] != GraphTopPerColumn+1 || more == nil || more.Label != "+2 more" || len(more.Hidden) != 2 || more.Filter != nil {
		t.Errorf("identity column: %d nodes, more %+v", perCol["identity"], more)
	}
	if perCol["call"] != 1 || perCol["resource"] != 1 {
		t.Errorf("columns %v", perCol)
	}
	into := 0
	for _, e := range g.Edges {
		if !ids[e.Source] || !ids[e.Target] {
			t.Errorf("edge to a node not drawn: %+v", e)
		}
		if strings.HasPrefix(e.Target, "resource:") {
			into += e.Count
		}
	}
	if into != 12 {
		t.Errorf("edges into the resource carry %d changes", into)
	}
}

func TestV2Search(t *testing.T) {
	s := newServer(t, v2Store(t), nil)
	empty := v2Get[V2Search](t, s, "/api/v2/search")
	if len(empty.Resources) != 0 || len(empty.Types) == 0 || len(empty.Types) > 8 {
		t.Errorf("empty search %+v", empty)
	}
	for i := 1; i < len(empty.Types); i++ {
		if empty.Types[i].Count > empty.Types[i-1].Count {
			t.Error("types are not by count")
		}
	}
	byName := v2Get[V2Search](t, s, "/api/v2/search?q=many-hands")
	if len(byName.Resources) != 1 || byName.Resources[0].Name != "app/many-hands" {
		t.Errorf("by name %+v", byName.Resources)
	}
	byARN := v2Get[V2Search](t, s, "/api/v2/search?q="+url.QueryEscape("parameter/app/many"))
	if len(byARN.Resources) != 1 {
		t.Errorf("by ARN %+v", byARN.Resources)
	}
	byType := v2Get[V2Search](t, s, "/api/v2/search?q=bucket")
	if len(byType.Types) == 0 || byType.Types[0].Value != "s3_bucket" {
		t.Errorf("type suggestions %+v", byType.Types)
	}
	if none := v2Get[V2Search](t, s, "/api/v2/search?q=StartThing"); len(none.Resources) != 0 {
		t.Errorf("a call that names no resource is offered: %+v", none.Resources)
	}
}

func TestV2Unexplained(t *testing.T) {
	s := newServer(t, v2Store(t), nil)
	u := v2Get[V2Unexplained](t, s, "/api/v2/unexplained")
	if u.Total == 0 || len(u.Reasons) != 3 || u.PageSize != PageSize {
		t.Fatalf("unexplained %+v", u)
	}
	unlistedItems := 0
	for i, it := range u.Items {
		if len(it.Reasons) == 0 || len(it.Why) != len(it.Reasons) {
			t.Errorf("item %+v", it)
		}
		if !it.Listed {
			unlistedItems++
		}
		if i > 0 && it.OccurredAt.After(u.Items[i-1].OccurredAt) {
			t.Error("not newest first")
		}
	}
	co := v2Get[V2Unexplained](t, s, "/api/v2/unexplained?reason=clickops")
	if co.Total != u.Reasons["clickops"] || co.Total == 0 {
		t.Errorf("reason chip says %d, list has %d", u.Reasons["clickops"], co.Total)
	}
	for _, it := range co.Items {
		if !slices.Contains(it.Reasons, "clickops") {
			t.Errorf("reason filter let %v through", it.Reasons)
		}
	}
	// The calls that name no resource are listed with the rest (nothing is
	// left out silently), counted, and listed alone on request.
	un := v2Get[V2Unexplained](t, s, "/api/v2/unexplained?unlisted=1")
	if u.NotListed != 2 || unlistedItems != 2 || un.Total != 2 || un.Items[0].Listed {
		t.Errorf("not listed %d, %d in the list, unlisted list %+v", u.NotListed, unlistedItems, un)
	}
	// The sidebar badge and the console tile equal the totals of the pages
	// they open, and the home page tiles equal the frame's totals.
	meta := v2Get[V2Meta](t, s, "/api/v2/meta")
	sum := v2Get[V2Summary](t, s, "/api/v2/summary")
	if meta.Unexplained != u.Total || meta.ClickOps != co.Total || sum.Unexplained != u.Total || sum.ClickOps != co.Total ||
		sum.Changes != meta.Changes || sum.NotListed.Changes != meta.NotListed.Changes || sum.NotListed.Calls != meta.NotListed.Calls {
		t.Errorf("totals disagree: meta %d/%d/%d, summary %d/%d/%d (not listed %+v vs %+v), unexplained page %d, console page %d",
			meta.Changes, meta.Unexplained, meta.ClickOps, sum.Changes, sum.Unexplained, sum.ClickOps, sum.NotListed, meta.NotListed, u.Total, co.Total)
	}
	nobody := v2Get[V2Unexplained](t, s, "/api/v2/unexplained?who=nobody&console=1")
	for _, it := range nobody.Items {
		if it.Who.Kind != WhoNobody || !slices.Contains(it.Reasons, "clickops") {
			t.Errorf("who and console filters let %+v through", it)
		}
	}
	if r := get(t, s, tokenA, "/api/v2/unexplained?reason=boring"); r.code != http.StatusBadRequest {
		t.Errorf("bad reason: %d", r.code)
	}
}

func TestV2Facet(t *testing.T) {
	st := v2Store(t)
	at := time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC)
	// 320 accounts: more than a dropdown should ever load at once.
	for i := range 320 {
		acct := fmt.Sprintf("3%011d", i)
		r := timeline.Row{Subject: "arn:aws:s3:::many-" + acct, EntityType: "s3_bucket", SourceEventID: "acct-" + acct,
			OccurredAt: at, Action: "create", SourceAction: "CreateBucket", SourceTenant: acct,
			Actor: timeline.Actor{SourceIdentity: "arn:aws:iam::" + acct + ":user/alice", Type: "IAMUser"}}
		addRow(t, st, r)
	}
	s := newServer(t, st, nil)
	a := v2Get[V2FacetValues](t, s, "/api/v2/facets/account")
	if len(a.Values) != FacetLimit || a.All < 320 || a.Matched != a.All || a.Values[0].Value != "111111111111" {
		t.Errorf("accounts: %d values of %d (matched %d), first %+v", len(a.Values), a.All, a.Matched, a.Values[0])
	}
	q := v2Get[V2FacetValues](t, s, "/api/v2/facets/account?fq=0000000031&limit=200")
	for _, v := range q.Values {
		if !strings.Contains(v.Value, "0000000031") {
			t.Errorf("fq let %s through", v.Value)
		}
	}
	if q.Matched != len(q.Values) || q.Matched < 2 {
		t.Errorf("fq matched %d, values %d", q.Matched, len(q.Values))
	}
	sel := v2Get[V2FacetValues](t, s, "/api/v2/facets/account?account=300000000319,999999999999&fq=nothing")
	if len(sel.Values) != 0 || len(sel.Selected) != 2 || sel.Selected[0].Count != 1 || sel.Selected[1].Count != 0 {
		t.Errorf("selected %+v", sel.Selected)
	}
	ty := v2Get[V2FacetValues](t, s, "/api/v2/facets/type?fq=BUCK&type=s3_bucket")
	if len(ty.Values) != 1 || ty.Values[0].Value != "s3_bucket" || ty.Values[0].Count < 320 {
		t.Errorf("type facet %+v", ty.Values)
	}
	// A selected type the other filters leave empty keeps its label.
	empty := v2Get[V2FacetValues](t, s, "/api/v2/facets/type?type=iam_user&account=999999999999")
	if len(empty.Selected) != 1 || empty.Selected[0].Label != "IAM user" || empty.Selected[0].Count != 0 {
		t.Errorf("selected label %+v", empty.Selected)
	}
	who := v2Get[V2FacetValues](t, s, "/api/v2/facets/who")
	if who.All != len(WhoKinds) {
		t.Errorf("who facet %+v", who)
	}
	for _, bad := range []string{"/api/v2/facets/region", "/api/v2/facets/type?limit=0", "/api/v2/facets/type?limit=999"} {
		if r := get(t, s, tokenA, bad); r.code == http.StatusOK {
			t.Errorf("%s: %d", bad, r.code)
		}
	}
}

func TestV2InternalError(t *testing.T) {
	s := newServer(t, v2Store(t), func(o *Options) { o.Attributor = failing{} })
	for _, p := range V2Routes {
		target := strings.Replace(strings.TrimPrefix(p, "GET "), "{id}", "x", 1)
		if r := get(t, s, tokenA, target); r.code != http.StatusInternalServerError || strings.Contains(string(r.body), "engine down") {
			t.Errorf("%s: %d %s", target, r.code, r.body)
		}
	}
	s = newServer(t, brokenStore{v2Store(t)}, nil)
	id := manyHandsID
	for _, p := range []string{"", "/timeline"} {
		if r := get(t, s, tokenA, "/api/v2/resources/"+id+p); r.code != http.StatusInternalServerError {
			t.Errorf("coverage error%s: %d", p, r.code)
		}
	}
}

func TestWebApp(t *testing.T) {
	s := newServer(t, v2Store(t), func(o *Options) { o.Auth = SingleOrg("org-a") })
	for _, p := range []string{"/", "/resources", "/resources/abc", "/unexplained"} {
		r := get(t, s, "", p)
		if r.code != http.StatusOK || !strings.Contains(r.hdr.Get("Content-Type"), "text/html") || r.hdr.Get("Cache-Control") != "no-cache" ||
			!bytes.Contains(r.body, []byte(`<div id="root">`)) {
			t.Errorf("%s: %d %s", p, r.code, r.hdr)
		}
		if bytes.Contains(r.body, []byte("<script>")) || bytes.Contains(r.body, []byte(" style=")) {
			t.Errorf("%s: inline script or style", p)
		}
		if csp := r.hdr.Get("Content-Security-Policy"); csp != CSP {
			t.Errorf("CSP %q", csp)
		}
	}
	idx := get(t, s, "", "/").body
	assets := 0
	for _, m := range strings.Split(string(idx), `"`) {
		if !strings.HasPrefix(m, "/assets/") {
			continue
		}
		assets++
		r := get(t, s, "", m)
		if r.code != http.StatusOK || !strings.Contains(r.hdr.Get("Cache-Control"), "immutable") || r.hdr.Get("Content-Type") == "" {
			t.Errorf("%s: %d %s", m, r.code, r.hdr)
		}
	}
	if assets < 2 {
		t.Errorf("index.html names %d assets", assets)
	}
	if r := get(t, s, "", "/icon.svg"); r.code != http.StatusOK || r.hdr.Get("Content-Type") != "image/svg+xml" {
		t.Errorf("icon: %d", r.code)
	}
	for _, p := range []string{"/assets/nope.js", "/assets/x.html", "/elsewhere"} {
		if r := get(t, s, "", p); r.code != http.StatusNotFound {
			t.Errorf("%s: %d", p, r.code)
		}
	}
	// The pages without JavaScript are kept under /classic/.
	if r := get(t, s, "", "/classic/unexplained"); r.code != http.StatusOK {
		t.Errorf("classic: %d", r.code)
	}
	// The app uses only what the CSP allows.
	for _, want := range []string{"script-src 'self'", "style-src 'self'", "font-src 'self'", "connect-src 'self'"} {
		if !strings.Contains(CSP, want) || strings.Contains(CSP, "unsafe") {
			t.Errorf("CSP lacks %s", want)
		}
	}
}

// TestV2MatchesSchemas keeps web/src/api/testdata equal to the server's
// answers; `bun run check-schemas` (in web/) parses those files with the
// Zod schemas of web/src/api/schemas.ts. Together they check the server's
// JSON against the schemas. -update-v2 rewrites the files.
func TestV2MatchesSchemas(t *testing.T) {
	s := newServer(t, v2Store(t), nil)
	id := manyHandsID
	targets := map[string]string{
		"meta":        "/api/v2/meta",
		"summary":     "/api/v2/summary",
		"resources":   "/api/v2/resources",
		"resource":    "/api/v2/resources/" + id,
		"timeline":    "/api/v2/resources/" + id + "/timeline",
		"graph":       "/api/v2/resources/" + id + "/graph",
		"search":      "/api/v2/search?q=bucket",
		"unexplained": "/api/v2/unexplained",
		"facet":       "/api/v2/facets/account?account=111111111111&fq=1",
	}
	dir := filepath.Join("..", "..", "web", "src", "api", "testdata")
	for name, target := range targets {
		r := get(t, s, tokenA, target)
		if r.code != http.StatusOK {
			t.Fatalf("%s: %d %s", target, r.code, r.body)
		}
		var buf bytes.Buffer
		if err := json.Indent(&buf, r.body, "", "  "); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name+".json")
		if *updateV2 {
			if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(want, buf.Bytes()) {
			t.Errorf("%s differs from the server's answer (go test ./internal/server -run TestV2MatchesSchemas -update-v2, then bun run check-schemas in web/)", path)
		}
	}
}

// One event that changes two resources: each resource's old value comes from
// its own earlier row, not from the other resource's row of the same event.
func TestV2TimelineBeforeIsPerSubject(t *testing.T) {
	st := store.NewMemory()
	at := time.Date(2026, 10, 20, 9, 0, 0, 0, time.UTC)
	iv := timeline.Interval{Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: "111111111111", Region: "us-east-1", EventClass: "management"},
		From: at.AddDate(0, 0, -7), To: at.AddDate(0, 0, 7), Status: timeline.CoverageBackfilled}
	if err := st.AddCoverage(context.Background(), "org-a", iv); err != nil {
		t.Fatal(err)
	}
	a, b := "arn:aws:ssm:us-east-1:111111111111:parameter/a", "arn:aws:ssm:us-east-1:111111111111:parameter/b"
	for i, ev := range []string{"multi-1", "multi-2"} {
		var rows []timeline.Row
		for _, subj := range []string{a, b} {
			r := timeline.Row{OrgID: "org-a", Subject: subj, EntityKey: "aws:" + subj, EntityType: "ssm_parameter", Source: timeline.SourceCloudTrail,
				SourceTenant: "111111111111", SourceRegion: "us-east-1", SourceEventID: ev, EventClass: "management",
				OccurredAt: at.Add(time.Duration(i) * time.Hour), Outcome: timeline.OutcomeSuccess, Action: "update", SourceAction: "PutParameter",
				Changed:           []timeline.Changed{{Path: "value", After: json.RawMessage(fmt.Sprintf("%q", subj[len(subj)-1:]+fmt.Sprint(i))), AfterKnown: true}},
				Actor:             timeline.Actor{SourceIdentity: "arn:aws:iam::111111111111:user/alice", Type: "IAMUser"},
				NormalizerVersion: "aws.cloudtrail/v1"}
			rows = append(rows, r)
		}
		if _, err := st.ReplaceEvent(context.Background(), rows[0].EventKey(), "aws.cloudtrail/v1", rows); err != nil {
			t.Fatal(err)
		}
	}
	s := newServer(t, st, nil)
	for _, subj := range []string{a, b} {
		tl := v2Get[V2Timeline](t, s, "/api/v2/resources/"+resourceID("aws:"+subj)+"/timeline")
		want := fmt.Sprintf("%q", subj[len(subj)-1:]+"0")
		if len(tl.Entries) != 2 || tl.Entries[0].Values[0].Before == nil || string(tl.Entries[0].Values[0].Before.Value) != want {
			t.Errorf("%s: before %+v, want %s", subj, tl.Entries[0].Values[0].Before, want)
		}
	}
}

func readCSV(t *testing.T, r response) [][]string {
	t.Helper()
	if r.code != http.StatusOK || r.hdr.Get("Content-Type") != "text/csv; charset=utf-8" || !strings.HasPrefix(r.hdr.Get("Content-Disposition"), "attachment; filename=") {
		t.Fatalf("csv: %d %v", r.code, r.hdr)
	}
	rows, err := csv.NewReader(bytes.NewReader(r.body)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestV2CSV(t *testing.T) {
	st := v2Store(t)
	// Names a spreadsheet would run as formulas.
	for i, name := range []string{"=HYPERLINK(\"x\")", "+cmd", "-2+3", "@SUM(A1)"} {
		addRow(t, st, timeline.Row{Subject: "arn:aws:s3:::" + name, EntityType: "s3_bucket", SourceEventID: fmt.Sprint("inj-", i),
			OccurredAt: time.Date(2026, 10, 3, 0, 0, i, 0, time.UTC), Action: "create", SourceAction: "CreateBucket",
			Actor: timeline.Actor{SourceIdentity: "arn:aws:iam::111111111111:user/alice", Type: "IAMUser"}})
	}
	s := newServer(t, st, nil)
	for _, q := range []string{"", "type=s3_bucket&sort=name", "who=nobody,person&sort=changes&dir=asc", "unlisted=1"} {
		list := v2Get[V2ResourceList](t, s, "/api/v2/resources?"+q)
		rows := readCSV(t, get(t, s, tokenA, "/api/v2/resources.csv?"+q+"&page=3"))
		if !slices.Equal(rows[0], ResourcesCSVHeader) || len(rows)-1 != list.Total {
			t.Errorf("%q: header %v, %d rows, view total %d", q, rows[0], len(rows)-1, list.Total)
			continue
		}
		// Same order as the list's first page.
		for i, it := range list.Items {
			if rows[i+1][4] != csvSafe(it.Subject) {
				t.Errorf("%q row %d: %s, list has %s", q, i, rows[i+1][4], it.Subject)
				break
			}
		}
	}
	rows := readCSV(t, get(t, s, tokenA, "/api/v2/resources.csv?type=s3_bucket"))
	inj := 0
	for _, row := range rows[1:] {
		for _, cell := range row {
			if cell != "" && strings.ContainsRune("=+-@", rune(cell[0])) {
				t.Errorf("formula cell %q", cell)
			}
		}
		if strings.HasPrefix(row[2], "'") {
			inj++
		}
	}
	if inj != 4 {
		t.Errorf("%d escaped names, want 4", inj)
	}
	m := v2Get[V2Meta](t, s, "/api/v2/meta")
	all := readCSV(t, get(t, s, tokenA, "/api/v2/changes.csv?type=nothing"))
	if !slices.Equal(all[0], ChangesCSVHeader) || len(all)-1 != m.Changes {
		t.Errorf("changes.csv: %d rows, %d changes", len(all)-1, m.Changes)
	}
	if r := get(t, s, tokenA, "/api/v2/resources.csv?sort=size"); r.code != http.StatusBadRequest {
		t.Errorf("bad sort: %d", r.code)
	}
	if r := get(t, s, tokenB, "/api/v2/changes.csv"); r.code != http.StatusOK || bytes.Contains(r.body, []byte("many-hands")) {
		t.Errorf("org-b export: %d", r.code)
	}
	for in, want := range map[string]string{"=1": "'=1", "+1": "'+1", "-1": "'-1", "@a": "'@a", "\tx": "'\tx", "\rx": "'\rx", "a=b": "a=b", "": ""} {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q", in, got)
		}
	}
	if csvTime(time.Time{}) != "" {
		t.Error("unknown time must be empty")
	}
}
