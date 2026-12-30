package export

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
	"github.com/LuD1161/SimpleChange/internal/view"
)

var t0 = time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)

func mk(id string, min int, action string, changed ...timeline.Changed) timeline.Row {
	return timeline.Row{
		OrgID: "o", Subject: "arn:aws:s3:::b", EntityKey: "aws:arn:aws:s3:::b", EntityType: "s3_bucket",
		Source: timeline.SourceCloudTrail, SourceTenant: "111111111111", SourceRegion: "us-east-1", SourceEventID: id,
		EventClass: "management", OccurredAt: t0.Add(time.Duration(min) * time.Minute), Outcome: timeline.OutcomeSuccess,
		Action: action, SourceAction: action, Changed: changed,
		Actor: timeline.Actor{SourceIdentity: "arn:aws:sts::111111111111:assumed-role/r/s", Type: "AssumedRole", AssertedIdentity: "s"},
	}
}

func entities() []*view.Entity {
	cov := view.NewCoverage([]timeline.Interval{{
		Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: "111111111111", Region: "us-east-1", EventClass: "management"},
		From:   t0.Add(-time.Hour), To: t0.Add(time.Hour), Status: timeline.CoverageBackfilled,
	}})
	failed := mk("f", 2, "update", timeline.Changed{Path: "bucketPolicy", AfterKnown: true})
	failed.Outcome = timeline.OutcomeFailure
	idc := mk("i", 3, "update", timeline.Changed{Path: "attachedPolicies", Op: timeline.OpAdd, AfterKnown: true})
	idc.Actor.OnBehalfOfUserID, idc.Actor.IdentityStoreARN = "u", "arn:aws:identitystore::111111111111:identitystore/d-1"
	rows := []timeline.Row{
		mk("a", 0, "update", timeline.Changed{Path: "Tagging", AfterKnown: true}),
		mk("b", 1, "delete"),
		failed,
		idc,
		mk("c", 4, "create"),
		mk("d", 5, "update", timeline.Changed{Path: "bucketPolicy", Op: timeline.OpSet, AfterKnown: true}),
	}
	return []*view.Entity{view.Build("o", "arn:aws:s3:::b", rows, cov, rules.MustDefault(), nil)}
}

func TestRows(t *testing.T) {
	tel := &telemetry.Read{}
	rows := Rows(entities(), nil, tel)
	if len(rows) != 5 || tel.ExportSkippedFail.Load() != 1 || tel.ExportedRows.Load() != 5 {
		t.Fatalf("%d rows, counters %d %d", len(rows), tel.ExportSkippedFail.Load(), tel.ExportedRows.Load())
	}
	want := map[string]string{
		"a": view.UnknownStartPrefix + "2026-10-25T00:00:00Z", // first lifetime without a create
		"b": view.UnknownStartPrefix + "2026-10-25T00:00:00Z", // its delete
		"i": view.UnknownStartPrefix + "2026-10-25T00:03:00Z", // after a delete: keeps unknown-start
		"c": "2026-10-25T00:04:00Z",
		"d": "2026-10-25T00:04:00Z",
	}
	for _, r := range rows {
		if r.Incarnation != want[r.SourceEventID] {
			t.Errorf("%s incarnation %q, want %q", r.SourceEventID, r.Incarnation, want[r.SourceEventID])
		}
	}
	if rows[2].Actor.EntityKey == "" || rows[0].Actor.EntityKey != "" {
		t.Errorf("actor links: %+v %+v", rows[2].Actor, rows[0].Actor)
	}
	if rows[2].Changed[0].Op != "add" || rows[4].Changed[0].Op != "" {
		t.Errorf("ops %+v %+v", rows[2].Changed, rows[4].Changed)
	}
	if d := rows[4].Changed[0]; d.BeforeKnown == nil || !*d.BeforeKnown || d.BeforeFrom != "c" {
		t.Errorf("before of d %+v", d)
	}
	if Rows(nil, nil, nil) != nil {
		t.Error("no entities gave rows")
	}
}

// Every exported line validates against the SimpleEvents timeline schema
// (testdata/timeline.schema.json, copied from SimpleEvents, see
// testdata/README.md).
func TestMatchesSchema(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, Rows(entities(), nil, nil)); err != nil {
		t.Fatal(err)
	}
	if n := validate(t, buf.Bytes()); n != 5 {
		t.Errorf("%d lines", n)
	}
}

// validate checks every line against the SimpleEvents timeline schema copy
// and returns the number of lines.
func validate(t *testing.T, data []byte) int {
	t.Helper()
	raw, err := os.ReadFile("testdata/timeline.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("timeline.schema.json", doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile("timeline.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	n := 0
	for sc.Scan() {
		n++
		inst, err := jsonschema.UnmarshalJSON(strings.NewReader(sc.Text()))
		if err != nil {
			t.Fatal(err)
		}
		if err := sch.Validate(inst); err != nil {
			t.Errorf("line %d: %v\n%s", n, err, sc.Text())
		}
	}
	return n
}

type failWriter struct{ after int }

func (f *failWriter) Write(p []byte) (int, error) {
	if f.after <= 0 {
		return 0, errors.New("disk full")
	}
	f.after--
	return len(p), nil
}

func TestWriteErrors(t *testing.T) {
	if err := Write(&failWriter{}, Rows(entities(), nil, nil)); err == nil {
		t.Error("write error not returned")
	}
	big := make([]Row, 0, 2000)
	for i := 0; i < 2000; i++ {
		big = append(big, Row{Source: strings.Repeat("x", 100)})
	}
	if err := Write(&failWriter{}, big); err == nil {
		t.Error("buffered write error not returned")
	}
}

// A "one of" before is written as the timeline format's ambiguous before:
// before_known false and before_candidates, the sorted set of row ids, with
// "unknown" for a value that is not known. It validates against the schema.
func TestAmbiguousBefore(t *testing.T) {
	cov := view.NewCoverage([]timeline.Interval{{
		Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: "111111111111", Region: "us-east-1", EventClass: "management"},
		From:   t0.Add(-time.Hour), To: t0.Add(time.Hour), Status: timeline.CoverageBackfilled,
	}})
	pol := func() timeline.Changed { return timeline.Changed{Path: "bucketPolicy", AfterKnown: true} }
	e := view.Build("o", "arn:aws:s3:::b", []timeline.Row{
		mk("c", 0, "create"), mk("w1", 1, "update", pol()), mk("w2", 1, "update", pol()), mk("z", 2, "update", pol()),
	}, cov, rules.MustDefault(), nil)
	got := map[string]Changed{}
	for _, r := range Rows([]*view.Entity{e}, nil, nil) {
		if len(r.Changed) > 0 {
			got[r.SourceEventID] = r.Changed[0]
		}
	}
	for id, want := range map[string][]string{"w1": {"c", "w2"}, "w2": {"c", "w1"}, "z": {"w1", "w2"}} {
		c := got[id]
		if c.BeforeKnown == nil || *c.BeforeKnown || c.BeforeFrom != "" || strings.Join(c.BeforeCandidates, ",") != strings.Join(want, ",") {
			t.Errorf("%s: %+v, want before_known false, candidates %v", id, c, want)
		}
	}
	var buf bytes.Buffer
	_ = Write(&buf, Rows([]*view.Entity{e}, nil, nil))
	if !strings.Contains(buf.String(), `"before_known":false,"before_candidates":["c","w2"]`) {
		t.Errorf("wire shape:\n%s", buf.String())
	}
	validate(t, buf.Bytes())
}

// A before across a coverage gap is written with before_reason
// "coverage_gap" and no candidates, also when the rows tie: the gap wins.
func TestCoverageGapBefore(t *testing.T) {
	cov := view.NewCoverage([]timeline.Interval{{
		Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: "111111111111", Region: "us-east-1", EventClass: "management"},
		From:   t0.Add(-time.Hour), To: t0.Add(time.Hour), Status: timeline.CoverageBackfilled,
	}})
	stop := mk("stop", 1, "update", timeline.Changed{Path: "logging", After: json.RawMessage("false"), AfterKnown: true})
	start := mk("start", 1, "update", timeline.Changed{Path: "logging", After: json.RawMessage("true"), AfterKnown: true})
	stop.EntityType, start.EntityType = "cloudtrail_trail", "cloudtrail_trail"
	if w, g := cov.AddTrails([][]timeline.Row{{start, stop}}); w != 1 || g != 1 {
		t.Fatalf("%d stop windows, %d gaps", w, g)
	}
	pol := func() timeline.Changed { return timeline.Changed{Path: "bucketPolicy", AfterKnown: true} }
	e := view.Build("o", "arn:aws:s3:::b", []timeline.Row{
		mk("c", 0, "create"), mk("w1", 1, "update", pol()), mk("w2", 1, "update", pol()), mk("z", 2, "update", pol()),
	}, cov, rules.MustDefault(), nil)
	var buf bytes.Buffer
	_ = Write(&buf, Rows([]*view.Entity{e}, nil, nil))
	if n := strings.Count(buf.String(), `"before_known":false,"before_reason":"coverage_gap"}`); n != 2 {
		t.Errorf("%d coverage_gap befores, want 2 (w1, w2):\n%s", n, buf.String())
	}
	if strings.Contains(buf.String(), `"before_candidates":["c"`) || !strings.Contains(buf.String(), `"before_candidates":["w1","w2"]`) {
		t.Errorf("candidates:\n%s", buf.String())
	}
	validate(t, buf.Bytes())
}

// TestIAMPathSubject: a role keyed by name is exported under each
// lifetime's full ARN (path included), the entity key staying name-only;
// a lifetime whose create was not read keeps the name-only ARN.
func TestIAMPathSubject(t *testing.T) {
	const role = "arn:aws:iam::111111111111:role/app"
	row := func(id string, m int, action, path string) timeline.Row {
		r := mk(id, m, action, timeline.Changed{Path: "p", AfterKnown: true})
		r.Subject, r.EntityKey, r.EntityType, r.SubjectPath = role, "aws:"+role, "iam_role", path
		return r
	}
	rows := []timeline.Row{row("u0", 0, "update", ""), row("d0", 1, "delete", ""), row("c1", 2, "create", "/service/"),
		row("u1", 3, "update", ""), row("d1", 4, "delete", ""), row("c2", 5, "create", "/app/")}
	got := map[string]string{}
	for _, r := range Rows([]*view.Entity{view.Build("o", role, rows, view.NewCoverage(nil), nil, nil)}, nil, nil) {
		got[r.SourceEventID] = r.Subject
		if r.EntityKey != "aws:"+role {
			t.Errorf("%s: entity key %s", r.SourceEventID, r.EntityKey)
		}
	}
	want := map[string]string{"u0": role, "d0": role,
		"c1": "arn:aws:iam::111111111111:role/service/app", "u1": "arn:aws:iam::111111111111:role/service/app", "d1": "arn:aws:iam::111111111111:role/service/app",
		"c2": "arn:aws:iam::111111111111:role/app/app"}
	for id, w := range want {
		if got[id] != w {
			t.Errorf("%s: subject %s, want %s", id, got[id], w)
		}
	}
}

// WriteLines writes the bytes Write writes for the same rows, whatever
// order the entities come in.
func TestWriteLinesMatchesWrite(t *testing.T) {
	ents := entities()
	var want bytes.Buffer
	if err := Write(&want, Rows(ents, nil, nil)); err != nil {
		t.Fatal(err)
	}
	var lines []Line
	for i := len(ents) - 1; i >= 0; i-- {
		var err error
		if lines, err = AppendLines(lines, Append(nil, ents[i], nil, nil)); err != nil {
			t.Fatal(err)
		}
	}
	tel := &telemetry.Read{}
	var got bytes.Buffer
	if err := WriteLines(&got, lines, tel); err != nil {
		t.Fatal(err)
	}
	if got.String() != want.String() || tel.ExportedRows.Load() != uint64(len(lines)) {
		t.Errorf("lines\n%s\nwant\n%s", got.String(), want.String())
	}
	if err := WriteLines(&failWriter{}, lines, nil); err == nil {
		t.Error("a failed write is not an error")
	}
}

// A service account the records prove is the actor's key; a person keeps
// theirs, and a row nothing proves stays without one.
func TestServiceAccountLinks(t *testing.T) {
	const sa = "oidc.eks.example.com/id/A:system:serviceaccount:payments:api"
	tel := &telemetry.Read{}
	links := func(_ *timeline.Actor, at time.Time) string {
		if at.Before(t0.Add(2 * time.Minute)) {
			return ""
		}
		return sa
	}
	got := map[string]string{}
	for _, r := range Rows(entities(), links, tel) {
		got[r.SourceEventID] = r.Actor.EntityKey
	}
	if got["a"] != "" || got["b"] != "" || got["c"] != sa || got["d"] != sa {
		t.Errorf("links %v", got)
	}
	if !strings.HasPrefix(got["i"], "person:") {
		t.Errorf("the Identity Center row is linked to %q, want its person", got["i"])
	}
	if n := tel.ExportServiceAccounts.Load(); n != 2 {
		t.Errorf("%d service account links counted, want 2", n)
	}
}
