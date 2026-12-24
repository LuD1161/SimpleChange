package view

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

const (
	subject = "arn:aws:s3:::example-change-1"
	tenant  = "111111111111"
	region  = "us-east-1"
)

var (
	t0  = time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)
	ctx = context.Background()
	rs  = rules.MustDefault()
)

func at(min int) time.Time { return t0.Add(time.Duration(min) * time.Minute) }

type opt func(*timeline.Row)

func failed(r *timeline.Row)        { r.Outcome, r.ErrorCode = timeline.OutcomeFailure, "AccessDenied" }
func by(actor string) opt           { return func(r *timeline.Row) { r.Actor.SourceIdentity = actor } }
func path(p string, known bool) opt { return pathOp(p, "", known) }
func inRegion(reg string) opt       { return func(r *timeline.Row) { r.SourceRegion = reg } }
func pathOp(p, op string, known bool) opt {
	return func(r *timeline.Row) {
		r.Changed = append(r.Changed, timeline.Changed{Path: p, Op: op, AfterKnown: known})
	}
}

func mk(id string, min int, action string, opts ...opt) timeline.Row {
	r := timeline.Row{
		OrgID: "o", Subject: subject, EntityKey: "aws:" + subject, EntityType: "s3_bucket",
		Source: timeline.SourceCloudTrail, SourceTenant: tenant, SourceRegion: region, SourceEventID: id,
		EventClass: "management", OccurredAt: at(min), Outcome: timeline.OutcomeSuccess, Action: action,
		SourceAction: action, Actor: timeline.Actor{SourceIdentity: "arn:aws:sts::111111111111:assumed-role/r/a"},
	}
	for _, o := range opts {
		o(&r)
	}
	return r
}

// covered is coverage of the test stream from minute a to minute b.
func covered(spans ...[2]int) *Coverage {
	var ivs []timeline.Interval
	for _, s := range spans {
		ivs = append(ivs, timeline.Interval{
			Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: tenant, Region: region, EventClass: "management"},
			From:   at(s[0]), To: at(s[1]), Status: timeline.CoverageBackfilled,
		})
	}
	return NewCoverage(ivs)
}

var all = covered([2]int{-1000, 100000})

func before(t *testing.T, e *Entity, id, p string) *Before {
	t.Helper()
	for _, rv := range e.Rows {
		if rv.Row.SourceEventID == id {
			for _, c := range rv.Changes {
				if c.Path == p {
					return c.Before
				}
			}
		}
	}
	t.Fatalf("no path %s on %s", p, id)
	return nil
}

func incOf(e *Entity, id string) string {
	for _, rv := range e.Rows {
		if rv.Row.SourceEventID == id {
			return rv.Incarnation
		}
	}
	return "missing"
}

// change.s3_bucket_recreated: one entity, two lifetimes; the second policy's
// before is the new bucket's initial (empty) policy, not the first lifetime's.
func TestRecreatedBucket(t *testing.T) {
	rows := []timeline.Row{
		mk("c1", 0, "create"),
		mk("p1", 5, "update", path("bucketPolicy", true)),
		mk("l1", 10, "update", path("LifecycleConfiguration", true)),
		mk("d1", 20, "delete"),
		mk("c2", 60, "create"),
		mk("p2", 65, "update", path("bucketPolicy", true)),
	}
	tel := &telemetry.Read{}
	e := Build("o", subject, rows, all, rs, tel)
	if len(e.Incarnations) != 2 || e.Incarnations[0].ID != FormatTime(at(0)) || e.Incarnations[1].ID != FormatTime(at(60)) {
		t.Fatalf("incarnations %+v", e.Incarnations)
	}
	if e.Incarnations[0].Ended == nil || e.Incarnations[1].Ended != nil || !e.Incarnations[1].StartKnown {
		t.Errorf("lifetime ends %+v", e.Incarnations)
	}
	if b := before(t, e, "p2", "bucketPolicy"); !b.Known || b.From != "c2" {
		t.Errorf("second policy before %+v, want from c2", b)
	}
	if b := before(t, e, "l1", "LifecycleConfiguration"); !b.Known || b.From != "c1" {
		t.Errorf("lifecycle before %+v, want from c1", b)
	}
	if e.Current().ID != FormatTime(at(60)) {
		t.Errorf("current %s", e.Current().ID)
	}
	if tel.Incarnations.Load() != 2 || tel.BeforeKnown.Load() != 3 {
		t.Errorf("read telemetry incarnations %d before_known %d", tel.Incarnations.Load(), tel.BeforeKnown.Load())
	}
}

// A row after a delete with no create starts a new lifetime and is never
// added to the deleted one.
func TestRowAfterDeleteStartsUnknownStart(t *testing.T) {
	rows := []timeline.Row{
		mk("p0", 0, "update", path("Tagging", true)),
		mk("d1", 10, "delete"),
		mk("p1", 30, "update", path("bucketPolicy", true)),
	}
	e := Build("o", subject, rows, all, rs, nil)
	if got := []string{incOf(e, "p0"), incOf(e, "d1"), incOf(e, "p1")}; !reflect.DeepEqual(got, []string{
		UnknownStartPrefix + FormatTime(at(0)), UnknownStartPrefix + FormatTime(at(0)), UnknownStartPrefix + FormatTime(at(30)),
	}) {
		t.Errorf("incarnations %v", got)
	}
	if b := before(t, e, "p0", "Tagging"); b.Known || b.Reason != BeforeLifetimeStart {
		t.Errorf("first row of an unknown-start lifetime: before %+v", b)
	}
}

// Failed calls are stored but never change a value or a lifetime.
func TestFailedCalls(t *testing.T) {
	rows := []timeline.Row{
		mk("c1", 0, "create"),
		mk("p1", 1, "update", path("bucketPolicy", true)),
		mk("x1", 2, "update", path("bucketPolicy", true), failed),
		mk("dx", 3, "delete", failed),
		mk("p2", 4, "update", path("bucketPolicy", true)),
		mk("d1", 5, "delete"),
		mk("x2", 6, "update", path("bucketPolicy", true), failed),
	}
	e := Build("o", subject, rows, all, rs, nil)
	if len(e.Incarnations) != 1 || e.Incarnations[0].Ended == nil || !e.Incarnations[0].Ended.Equal(at(5)) {
		t.Fatalf("a failed delete ended a lifetime: %+v", e.Incarnations)
	}
	if b := before(t, e, "p2", "bucketPolicy"); b.From != "p1" {
		t.Errorf("before of p2 from %s, want p1 (the failed call is not a value)", b.From)
	}
	if b := before(t, e, "x1", "bucketPolicy"); b != nil {
		t.Errorf("failed row got a before: %+v", b)
	}
	if incOf(e, "x2") != "" || incOf(e, "x1") != FormatTime(at(0)) {
		t.Errorf("failed rows: x1 in %q, x2 in %q", incOf(e, "x1"), incOf(e, "x2"))
	}
	if _, err := e.IncarnationAt(at(6), ""); !errors.Is(err, ErrOutsideLifetime) {
		t.Errorf("link to a failed row outside a lifetime: %v", err)
	}
}

// before across a coverage gap is unknown; a late backfill page that fills
// the gap makes it known without rewriting a row.
func TestCoverageGapAndLateBackfill(t *testing.T) {
	rows := []timeline.Row{
		mk("c1", 0, "create"),
		mk("p1", 10, "update", path("bucketPolicy", true)),
		mk("p2", 100, "update", path("bucketPolicy", true)),
	}
	gap := covered([2]int{0, 20}, [2]int{50, 200})
	tel := &telemetry.Read{}
	e := Build("o", subject, rows, gap, rs, tel)
	if b := before(t, e, "p2", "bucketPolicy"); b.Known || b.Reason != BeforeCoverageGap {
		t.Errorf("before across a gap: %+v", b)
	}
	if tel.BeforeUnknownGap.Load() != 1 {
		t.Errorf("gap counter %d", tel.BeforeUnknownGap.Load())
	}
	filled := covered([2]int{0, 20}, [2]int{50, 200}, [2]int{20, 50})
	e = Build("o", subject, rows, filled, rs, nil)
	if b := before(t, e, "p2", "bucketPolicy"); !b.Known || b.From != "p1" {
		t.Errorf("before after the gap was filled: %+v", b)
	}
	if e.CoveredFrom == nil || !e.CoveredFrom.Equal(at(0)) {
		t.Errorf("covered from %v", e.CoveredFrom)
	}
	// A second region writing the entity must be covered too.
	rows = append(rows, mk("p3", 110, "update", path("bucketPolicy", true), inRegion("eu-west-1")))
	e = Build("o", subject, rows, filled, rs, nil)
	if b := before(t, e, "p3", "bucketPolicy"); b.Known {
		t.Errorf("before with an uncovered stream: %+v", b)
	}
}

// docs/adr/0003: an unknown-start id moves when a backfill brings an earlier
// row, so links use (subject, occurred_at of a row) and resolve to whichever
// lifetime holds that row now.
func TestLinksSurviveBackfillMovingUnknownStart(t *testing.T) {
	m := store.NewMemory()
	rd := &Reader{Store: m, Rules: rs}
	put := func(rows ...timeline.Row) {
		for _, r := range rows {
			if _, err := m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Live data first: two updates of a bucket whose create we have not seen.
	put(mk("p5", 50, "update", path("bucketPolicy", true)), mk("p6", 60, "update", path("Tagging", true)))
	link := at(60) // a link to the Tagging change, stored somewhere else
	inc, err := rd.IncarnationOf(ctx, "o", subject, link, "")
	if err != nil {
		t.Fatal(err)
	}
	idBefore := inc.ID
	if idBefore != UnknownStartPrefix+FormatTime(at(50)) {
		t.Fatalf("id before backfill %s", idBefore)
	}
	// The backfill page brings an earlier row of the same lifetime.
	put(mk("p1", 10, "update", path("Tagging", true)))
	inc, err = rd.IncarnationOf(ctx, "o", subject, link, "")
	if err != nil {
		t.Fatal(err)
	}
	if inc.ID == idBefore || inc.ID != UnknownStartPrefix+FormatTime(at(10)) {
		t.Errorf("id did not move as the ADR says: %s", inc.ID)
	}
	if len(inc.Rows) != 3 {
		t.Errorf("link resolved to a lifetime with %d rows, want all 3", len(inc.Rows))
	}
	// A backfill that brings a delete and a create splits the lifetime; the
	// link still lands on the lifetime that holds its row.
	put(mk("d1", 20, "delete"), mk("c1", 30, "create"))
	inc, _ = rd.IncarnationOf(ctx, "o", subject, link, "")
	if inc.ID != FormatTime(at(30)) || !inc.StartKnown {
		t.Errorf("after the split the link resolves to %s", inc.ID)
	}
	if _, err := rd.IncarnationOf(ctx, "o", subject, at(999), ""); !errors.Is(err, ErrNoRowAt) {
		t.Errorf("no row: %v", err)
	}
}

func TestIncarnationAtAmbiguous(t *testing.T) {
	rows := []timeline.Row{mk("c1", 0, "create"), mk("d1", 5, "delete"), mk("c2", 5, "create")}
	e := Build("o", subject, rows, all, rs, nil)
	if _, err := e.IncarnationAt(at(5), ""); !errors.Is(err, ErrAmbiguousRowTime) {
		t.Errorf("delete and create in one second: %v", err)
	}
	if (&Entity{}).Current() != nil {
		t.Error("empty entity has a current lifetime")
	}
}

// change.same_second_policy: rows of one entity in one CloudTrail second are
// flagged whoever made them and whatever they wrote; a failed call made no
// change and is not.
func TestOrderAmbiguous(t *testing.T) {
	rows := []timeline.Row{
		mk("c1", 0, "create"),
		mk("a", 1, "update", path("bucketPolicy", true), by("arn:one")),
		mk("b", 1, "update", path("bucketPolicy", true), by("arn:two")),
		mk("c", 2, "update", path("bucketPolicy", true), by("arn:one")),
		mk("d", 2, "update", path("Tagging", true), by("arn:one")),
		mk("e", 3, "update", path("bucketPolicy", true), by("arn:one")),
		mk("f", 3, "update", path("bucketPolicy", true), by("arn:two"), failed),
	}
	tel := &telemetry.Read{}
	e := Build("o", subject, rows, all, rs, tel)
	for _, rv := range e.Rows {
		want := slices.Contains([]string{"a", "b", "c", "d"}, rv.Row.SourceEventID)
		if got := len(rv.Flags) > 0; got != want {
			t.Errorf("%s flagged %v, want %v", rv.Row.SourceEventID, got, want)
		}
	}
	if b := before(t, e, "d", "Tagging"); !b.Known || b.From != "c1" {
		t.Errorf("a tie on other paths leaves d's before known: %+v", b)
	}
	if tel.OrderAmbiguous.Load() != 4 {
		t.Errorf("counter %d", tel.OrderAmbiguous.Load())
	}
}

func TestOpsAndWholeEntity(t *testing.T) {
	rows := []timeline.Row{
		mk("x0", 0, "update", pathOp("attachedPolicies", timeline.OpAdd, true)),
		mk("x1", 1, "update", pathOp("attachedPolicies", timeline.OpAdd, true)),
		mk("c1", 2, "create", path("assumeRolePolicyDocument", true)),
		mk("x2", 3, "update", pathOp("attachedPolicies", timeline.OpAdd, true)),
		mk("x3", 4, "update", pathOp("attachedPolicies", timeline.OpRemove, true)),
		mk("x4", 5, "update", path("assumeRolePolicyDocument", true)),
		mk("x5", 6, "update", path(timeline.AnyPath, false)),
		mk("x6", 7, "update", path("assumeRolePolicyDocument", true)),
		mk("x7", 8, "update", path("value", false)),
		mk("x8", 9, "update", path("value", true)),
	}
	e := Build("o", subject, rows, all, rs, &telemetry.Read{})
	cases := map[string]struct {
		path  string
		known bool
		from  string
	}{
		"x0": {"attachedPolicies", false, ""},  // unknown-start collection: unknown
		"x1": {"attachedPolicies", true, "x0"}, // the previous row that wrote the path (docs/adr/0003)
		"x2": {"attachedPolicies", true, "c1"}, // a create starts every path known
		"x3": {"attachedPolicies", true, "x2"}, // known + known add
		"x4": {"assumeRolePolicyDocument", true, "c1"},
		"x6": {"assumeRolePolicyDocument", false, ""}, // "*" made everything unknown
		"x8": {"value", false, "x7"},                  // x7 set it, but the log never carried the value
	}
	for id, c := range cases {
		b := before(t, e, id, c.path)
		if b.Known != c.known || b.From != c.from {
			t.Errorf("%s %s: before %+v, want known=%v from=%q", id, c.path, b, c.known, c.from)
		}
	}
	if b := before(t, e, "x5", timeline.AnyPath); b == nil || !b.Known || b.From != "c1" {
		t.Errorf("the whole-entity path's before is the entity as created: %+v", b)
	}
}

// Nothing depends on arrival order: rows inserted in any order give the
// same derived timeline.
func TestArrivalOrderDoesNotMatter(t *testing.T) {
	var rows []timeline.Row
	for i := 0; i < 40; i++ {
		switch i % 10 {
		case 0:
			rows = append(rows, mk(fmt.Sprintf("e%02d", i), i, "create"))
		case 9:
			rows = append(rows, mk(fmt.Sprintf("e%02d", i), i, "delete"))
		default:
			rows = append(rows, mk(fmt.Sprintf("e%02d", i), i/3, "update", path("bucketPolicy", true), by(fmt.Sprint(i%2))))
		}
	}
	var want *Entity
	for seed := uint64(0); seed < 5; seed++ {
		shuffled := append([]timeline.Row(nil), rows...)
		rand.New(rand.NewPCG(seed, seed)).Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		m := store.NewMemory()
		for _, r := range shuffled {
			_, _ = m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r})
		}
		_ = m.AddCoverage(ctx, "o", timeline.Interval{Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: tenant, Region: region, EventClass: "management"}, From: at(-1), To: at(100), Status: timeline.CoverageBackfilled})
		got, err := (&Reader{Store: m, Rules: rs}).Entity(ctx, "o", subject)
		if err != nil {
			t.Fatal(err)
		}
		if want == nil {
			want = got
		} else if !reflect.DeepEqual(want, got) {
			t.Fatalf("seed %d: a different arrival order changed the timeline", seed)
		}
	}
	ents, err := (&Reader{Store: store.NewMemory(), Rules: rs}).All(ctx, "o")
	if err != nil || len(ents) != 0 {
		t.Errorf("All on an empty store: %v %v", ents, err)
	}
}

func TestCovered(t *testing.T) {
	s := timeline.Stream{Source: "x", Tenant: "1", Region: "r", EventClass: "management"}
	iv := func(a, b int, st timeline.CoverageStatus) timeline.Interval {
		return timeline.Interval{Stream: s, From: at(a), To: at(b), Status: st}
	}
	c := NewCoverage([]timeline.Interval{
		iv(10, 20, timeline.CoverageBackfilled),
		iv(30, 40, timeline.CoverageBackfilled),
		iv(15, 35, timeline.CoverageFailed),                                                         // a failed page covers nothing
		{Stream: s, From: at(40).Add(time.Second), To: at(50), Status: timeline.CoverageBackfilled}, // joins within a second
	})
	cases := []struct {
		a, b int
		want bool
	}{{10, 20, true}, {12, 18, true}, {5, 15, false}, {15, 35, false}, {30, 50, true}, {30, 55, false}, {35, 45, true}}
	for _, k := range cases {
		if got := c.Covered(s, at(k.a), at(k.b)); got != k.want {
			t.Errorf("Covered(%d, %d) = %v, want %v", k.a, k.b, got, k.want)
		}
	}
	if c.Covered(timeline.Stream{Source: "other"}, at(0), at(1)) {
		t.Error("a stream with no intervals is covered")
	}
}

type badStore struct {
	store.Store
	covErr, rowsErr, subjErr bool
}

func (b badStore) Coverage(context.Context, string) ([]timeline.Interval, error) {
	if b.covErr {
		return nil, errors.New("down")
	}
	return nil, nil
}

func (b badStore) EntityRows(context.Context, string, string) ([]timeline.Row, error) {
	if b.rowsErr {
		return nil, errors.New("down")
	}
	return nil, nil
}

func (b badStore) Subjects(context.Context, string) ([]string, error) {
	if b.subjErr {
		return nil, errors.New("down")
	}
	return []string{"s"}, nil
}

func TestReaderErrors(t *testing.T) {
	for _, s := range []badStore{{covErr: true}, {rowsErr: true}, {subjErr: true}} {
		rd := &Reader{Store: s, Rules: rs}
		_, err1 := rd.Entity(ctx, "o", "s")
		_, err2 := rd.All(ctx, "o")
		_, err3 := rd.IncarnationOf(ctx, "o", "s", t0, "")
		if err2 == nil || (!s.subjErr && (err1 == nil || err3 == nil)) {
			t.Errorf("%+v: errors %v %v %v", s, err1, err2, err3)
		}
	}
}

func flagged(e *Entity, id string) bool {
	for _, rv := range e.Rows {
		if rv.Row.SourceEventID == id {
			return slices.Contains(rv.Flags, FlagOrderAmbiguous)
		}
	}
	return false
}

// A single-actor replace (Terraform delete + create of one name in one
// CloudTrail second). Ids tie-break the stored order, and "a-create" sorts
// before "f-del"; the derived order must still be delete then create, the
// only order possible while the first lifetime is open, and both rows are
// flagged because the log cannot order them.
func TestSameSecondReplace(t *testing.T) {
	rows := []timeline.Row{
		mk("c0", 0, "create"),
		mk("a-create", 5, "create"),
		mk("f-del", 5, "delete"),
		mk("p1", 6, "update", path("bucketPolicy", true)),
	}
	e := Build("o", subject, rows, all, rs, nil)
	if len(e.Incarnations) != 2 {
		t.Fatalf("incarnations %+v", e.Incarnations)
	}
	first, cur := e.Incarnations[0], e.Current()
	if first.Ended == nil || !first.Ended.Equal(at(5)) {
		t.Errorf("first lifetime not ended by the same-second delete: %+v", first)
	}
	if cur.Ended != nil || !cur.StartKnown || incOf(e, "a-create") != cur.ID || incOf(e, "f-del") != first.ID {
		t.Errorf("live bucket shows as deleted or rows in the wrong lifetime: %+v", e.Incarnations)
	}
	if b := before(t, e, "p1", "bucketPolicy"); !b.Known || b.From != "a-create" {
		t.Errorf("before after the replace %+v, want from a-create", b)
	}
	if !flagged(e, "a-create") || !flagged(e, "f-del") || flagged(e, "p1") {
		t.Error("a same-second lifecycle tie is not flagged order_ambiguous")
	}
}

// Two writes of one path in one second by the same actor: the order is
// unknown, so both are flagged and neither before can name one row; it is
// one of the values the tie could have followed.
func TestSameSecondSamePathOneActor(t *testing.T) {
	rows := []timeline.Row{
		mk("c0", 0, "create"),
		mk("w1", 5, "update", path("bucketPolicy", true)),
		mk("w2", 5, "update", path("bucketPolicy", true)),
		mk("w3", 5, "update", path("Tagging", true)),
		mk("w4", 9, "update", path("bucketPolicy", true)),
	}
	tel := &telemetry.Read{}
	e := Build("o", subject, rows, all, rs, tel)
	for _, id := range []string{"w1", "w2"} {
		if !flagged(e, id) {
			t.Errorf("%s not flagged", id)
		}
		b := before(t, e, id, "bucketPolicy")
		if b.Known || b.Reason != BeforeOrderAmbiguous || len(b.OneOf) != 2 || b.OneOf[0] != "c0" {
			t.Errorf("%s before %+v, want unknown order with one_of [c0, other]", id, b)
		}
	}
	if b := before(t, e, "w3", "Tagging"); !b.Known || b.From != "c0" {
		t.Errorf("a different path in the tie keeps its before: %+v", b)
	}
	if b := before(t, e, "w4", "bucketPolicy"); b.Known || b.Reason != BeforeOrderAmbiguous || len(b.OneOf) != 2 {
		t.Errorf("after the tie, the value is whichever write came last: %+v", b)
	}
	if tel.BeforeAmbiguous.Load() != 3 {
		t.Errorf("ambiguous before counter %d", tel.BeforeAmbiguous.Load())
	}
}

// Create, delete, create of one name in one second: two lifetimes that
// started in the same second still get distinct ids, and a link can name the
// row's event to resolve the second.
func TestCreateDeleteCreateOneSecond(t *testing.T) {
	rows := []timeline.Row{mk("c1", 5, "create"), mk("c2", 5, "create"), mk("d1", 5, "delete")}
	e := Build("o", subject, rows, all, rs, nil)
	if len(e.Incarnations) != 2 || e.Incarnations[0].ID == e.Incarnations[1].ID {
		t.Fatalf("lifetime ids not unique: %+v", e.Incarnations)
	}
	if _, err := e.IncarnationAt(at(5), ""); !errors.Is(err, ErrAmbiguousRowTime) {
		t.Errorf("row time alone: %v", err)
	}
	inc, err := e.IncarnationAt(at(5), incCreate(e, 1))
	if err != nil || inc.ID != e.Incarnations[1].ID {
		t.Errorf("by event id: %+v %v", inc, err)
	}
	if _, err := e.IncarnationAt(at(5), "nope"); !errors.Is(err, ErrNoRowAt) {
		t.Errorf("unknown event id: %v", err)
	}
}

// incCreate is the source_event_id of the create row of lifetime i.
func incCreate(e *Entity, i int) string {
	return e.Rows[e.Incarnations[i].Rows[0]].Row.SourceEventID
}

// inOrder sorts rows into stored timeline order (time, then event id), as
// store.EntityRows returns them.
func inOrder(rows ...timeline.Row) []timeline.Row {
	sort.SliceStable(rows, func(i, j int) bool {
		if !rows[i].OccurredAt.Equal(rows[j].OccurredAt) {
			return rows[i].OccurredAt.Before(rows[j].OccurredAt)
		}
		return rows[i].SourceEventID < rows[j].SourceEventID
	})
	return rows
}

// A whole-entity write ("*") and a write of p in one second, same actor (for
// example ModifyInstanceAttribute and CreateTags on one instance). If "*"
// came last, p is unknown afterwards; if p came last, p is the write's
// value. So p after the second is one of those, which includes an unknown,
// and the result must not depend on which event id sorts first.
func TestStarTieWithPathWrite(t *testing.T) {
	for _, ids := range [][2]string{{"a-star", "b-p"}, {"b-star", "a-p"}} {
		star, pw := ids[0], ids[1]
		e := Build("o", subject, inOrder(
			mk("c0", 0, "create"),
			mk("p0", 1, "update", path("p", true)),
			mk(star, 2, "update", path(timeline.AnyPath, false)),
			mk(pw, 2, "update", path("p", true)),
			mk("z", 3, "update", path("p", true)),
		), all, rs, nil)
		// After the second, p is as pw or as the "*" row left it.
		if b := before(t, e, "z", "p"); b.Known || b.Reason != BeforeOrderAmbiguous || !reflect.DeepEqual(b.OneOf, candidates([]string{pw, star})) {
			t.Errorf("%v: z before %+v, want one of [%s %s]", ids, b, pw, star)
		}
		// Before pw, p is p0's value (pw first) or as "*" left it.
		if b := before(t, e, pw, "p"); b.Known || b.Reason != BeforeOrderAmbiguous || !reflect.DeepEqual(b.OneOf, candidates([]string{"p0", star})) {
			t.Errorf("%v: %s before %+v, want one of [p0 %s]", ids, pw, b, star)
		}
		// The "*" row's own before: the entity as created, or as pw left it.
		if b := before(t, e, star, timeline.AnyPath); b == nil || b.Known || b.Reason != BeforeOrderAmbiguous || !reflect.DeepEqual(b.OneOf, candidates([]string{"c0", pw})) {
			t.Errorf("%v: %s own before %+v, want one of [c0 %s]", ids, star, b, pw)
		}
		if !flagged(e, star) || !flagged(e, pw) || flagged(e, "z") {
			t.Errorf("%v: a same-second whole-entity write is not flagged", ids)
		}
	}
	// A path the tie's other rows do not write is simply unknown after "*".
	e := Build("o", subject, inOrder(
		mk("c0", 0, "create"),
		mk("q0", 1, "update", path("q", true)),
		mk("s", 2, "update", path(timeline.AnyPath, false)),
		mk("w", 2, "update", path("p", true)),
		mk("z", 3, "update", path("q", true)),
	), all, rs, nil)
	if b := before(t, e, "z", "q"); b.Known || b.Reason != BeforeNotInLog {
		t.Errorf("q after a whole-entity write: %+v", b)
	}
}

// A coverage gap after a same-second tie is a coverage gap, not an
// ordering problem: the gap takes precedence.
func TestGapAfterTie(t *testing.T) {
	tel := &telemetry.Read{}
	e := Build("o", subject, inOrder(
		mk("c0", 0, "create"),
		mk("w1", 1, "update", path("p", true)),
		mk("w2", 1, "update", path("p", true)),
		mk("z", 50, "update", path("p", true)),
	), covered([2]int{-10, 10}, [2]int{40, 60}), rs, tel)
	if b := before(t, e, "z", "p"); b.Known || b.Reason != BeforeCoverageGap || len(b.OneOf) != 0 {
		t.Errorf("z before %+v, want coverage_gap", b)
	}
	if tel.BeforeUnknownGap.Load() != 1 {
		t.Errorf("gap counter %d", tel.BeforeUnknownGap.Load())
	}
}

// Two adds (or two removes) on one collection in one second commute: the
// result is the same in either order, so their befores are not "one of"
// (the rows are still flagged: their order is unknown). An add and a
// remove, or a set, still conflict.
func TestCommutingCollectionWrites(t *testing.T) {
	const col = "attachedPolicies"
	for name, c := range map[string]struct {
		a, b      string
		ambiguous bool
	}{
		"two adds":       {timeline.OpAdd, timeline.OpAdd, false},
		"two removes":    {timeline.OpRemove, timeline.OpRemove, false},
		"add and remove": {timeline.OpAdd, timeline.OpRemove, true},
		"set and add":    {timeline.OpSet, timeline.OpAdd, true},
	} {
		e := Build("o", subject, inOrder(
			mk("c0", 0, "create", path(col, true)),
			mk("x1", 1, "update", member(c.a, "arn:p1")),
			mk("x2", 1, "update", member(c.b, "arn:p2")),
		), all, rs, nil)
		if !flagged(e, "x1") || !flagged(e, "x2") {
			t.Errorf("%s: a same-second pair is not flagged", name)
		}
		got := before(t, e, "x2", col).Reason == BeforeOrderAmbiguous
		if got != c.ambiguous {
			t.Errorf("%s: ambiguous %v, want %v (%+v)", name, got, c.ambiguous, before(t, e, "x2", col))
		}
	}
}

// Candidate sets follow the timeline truth's rules: the value before the
// instant is a row id, the previous tie's set, or "unknown"; the other tied
// rows add their ids, whether or not they carried their value.
func TestCandidateSets(t *testing.T) {
	e := Build("o", subject, inOrder(
		mk("u0", 0, "update", path("q", true)), // unknown-start: p never set
		mk("w1", 1, "update", path("p", true)),
		mk("w2", 1, "update", path("p", false)),
		mk("v1", 2, "update", path("p", true)),
		mk("v2", 2, "update", path("p", true)),
		mk("z", 3, "update", path("p", true)),
	), all, rs, nil)
	for id, want := range map[string][]string{
		"w1": {"unknown", "w2"},
		"w2": {"unknown", "w1"},
		"v1": {"v2", "w1", "w2"},
		"v2": {"v1", "w1", "w2"},
		"z":  {"v1", "v2"},
	} {
		if b := before(t, e, id, "p"); b.Known || b.Reason != BeforeOrderAmbiguous || !reflect.DeepEqual(b.OneOf, want) {
			t.Errorf("%s: %+v, want one of %v", id, b, want)
		}
	}
}

// member is a change of one named member of the attachedPolicies collection.
func member(op, m string) opt {
	return func(r *timeline.Row) {
		r.Changed = append(r.Changed, timeline.Changed{Path: "attachedPolicies", Op: op, After: []byte(`"` + m + `"`), AfterKnown: true})
	}
}

// Adds on one collection commute whatever members they name: a set add is
// idempotent, so the same member twice, or a member the log does not name,
// gives the same collection in any order. Each keeps the before of the row
// order, which is the previous row that wrote the collection (docs/adr/0003,
// "The value before a change"), also when that row was an add to a collection whose
// earlier content is unknown. The rows are still flagged.
func TestAddsCommuteWhateverTheMembers(t *testing.T) {
	const col = "attachedPolicies"
	for name, ms := range map[string][2]opt{
		"distinct":    {member(timeline.OpAdd, "arn:p1"), member(timeline.OpAdd, "arn:p2")},
		"same member": {member(timeline.OpAdd, "arn:p1"), member(timeline.OpAdd, "arn:p1")},
		"unnamed":     {pathOp(col, timeline.OpAdd, false), member(timeline.OpAdd, "arn:p2")},
		"removes":     {member(timeline.OpRemove, "arn:p1"), member(timeline.OpRemove, "arn:p1")},
	} {
		e := Build("o", subject, inOrder(
			mk("u0", 0, "update", path("q", true)), // unknown-start: col never set
			mk("a1", 1, "update", ms[0]),
			mk("a2", 1, "update", ms[1]),
		), all, rs, nil)
		if b := before(t, e, "a1", col); b.Known || b.Reason != BeforeLifetimeStart {
			t.Errorf("%s: a1 %+v", name, b)
		}
		b := before(t, e, "a2", col)
		switch {
		case name == "unnamed": // a1 did not carry its value: unknown, but not a tie
			if b.Known || b.Reason != BeforeNotInLog {
				t.Errorf("%s: a2 %+v, want not_in_log", name, b)
			}
		case !b.Known || b.From != "a1":
			t.Errorf("%s: a2 after a commuting write: %+v, want known from a1", name, b)
		}
		if !flagged(e, "a1") || !flagged(e, "a2") {
			t.Errorf("%s: commuting rows are not flagged", name)
		}
	}
	// An add with a remove, or with a set, ties.
	for name, ms := range map[string][2]opt{
		"add and remove": {member(timeline.OpAdd, "arn:p1"), member(timeline.OpRemove, "arn:p2")},
		"add and set":    {member(timeline.OpAdd, "arn:p1"), path(col, true)},
	} {
		e := Build("o", subject, []timeline.Row{mk("c0", 0, "create"), mk("a1", 1, "update", ms[0]), mk("a2", 1, "update", ms[1])}, all, rs, nil)
		if b := before(t, e, "a2", col); b.Reason != BeforeOrderAmbiguous {
			t.Errorf("%s: %+v, want a tie", name, b)
		}
	}
}

// A whole-entity row outside any tie has a before like any path: the entity
// as created, or as the previous whole-entity row left it.
func TestStarBefore(t *testing.T) {
	e := Build("o", subject, []timeline.Row{
		mk("c0", 0, "create"),
		mk("s1", 1, "update", path(timeline.AnyPath, false)),
		mk("s2", 2, "update", path(timeline.AnyPath, false)),
	}, all, rs, nil)
	if b := before(t, e, "s1", timeline.AnyPath); b == nil || !b.Known || b.From != "c0" {
		t.Errorf("s1: %+v", b)
	}
	if b := before(t, e, "s2", timeline.AnyPath); b == nil || b.Known || b.Reason != BeforeNotInLog {
		t.Errorf("s2: %+v", b)
	}
}

// trailRow is a StopLogging, StartLogging, DeleteTrail or CreateTrail row of
// the trail org-trail in account acct, shaped as the rule set writes it.
func trailRow(id string, min int, call, acct string) timeline.Row {
	return trailRowOf("org-trail", id, min, call, acct)
}

func trailRowOf(trail, id string, min int, call, acct string) timeline.Row {
	var r timeline.Row
	switch call {
	case "StopLogging", "StartLogging":
		r = mk(id, min, "update", func(r *timeline.Row) {
			r.Changed = append(r.Changed, timeline.Changed{Path: "logging", After: json.RawMessage(strconv.FormatBool(call == "StartLogging")), AfterKnown: true})
		})
	case "DeleteTrail":
		r = mk(id, min, "delete")
	case "CreateTrail":
		r = mk(id, min, "create")
	default:
		panic("trailRowOf: unknown call " + call)
	}
	r.SourceAction = call
	r.Subject = "arn:aws:cloudtrail:us-east-1:" + acct + ":trail/" + trail
	r.EntityKey, r.EntityType, r.SourceTenant = "aws:"+r.Subject, "cloudtrail_trail", acct
	return r
}

// seenAt is the evidence ingest records: events of the account delivered at
// minute min.
func seenAt(min int) timeline.Interval {
	return timeline.Interval{Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: tenant, EventClass: "management"},
		From: at(min), To: at(min), Status: timeline.CoverageEventsSeen}
}

// While a trail of the account was stopped, a change may have been missed:
// a before across, or touching, that window is a coverage gap, and the gap
// beats a tie. The window is derived at read time from the trail's own
// StopLogging and StartLogging rows, so it does not depend on arrival order.
func TestTrailStopIsAGap(t *testing.T) {
	m := store.NewMemory()
	put := func(rows ...timeline.Row) {
		for _, r := range rows {
			if _, err := m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}); err != nil {
				t.Fatal(err)
			}
		}
	}
	put(
		mk("c0", 0, "create"),
		mk("w1", 5, "update", path("p", true)), mk("w2", 5, "update", path("p", true)),
		mk("y", 6, "update", path("q", true)),
		mk("z", 20, "update", path("q", true)),
		trailRow("stop", 4, "StopLogging", tenant), trailRow("start", 5, "StartLogging", tenant),
		// Another account's stopped trail, and a stop never followed by a
		// start while the account's events kept arriving.
		trailRow("stop-other", 10, "StopLogging", "222222222222"), trailRow("start-other", 30, "StartLogging", "222222222222"),
		trailRow("stop-open", 15, "StopLogging", tenant),
	)
	_ = m.AddCoverage(ctx, "o", timeline.Interval{Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: tenant, Region: region, EventClass: "management"},
		From: at(-10), To: at(100), Status: timeline.CoverageBackfilled})
	_ = m.AddCoverage(ctx, "o", seenAt(16))
	tel := &telemetry.Read{}
	rd := &Reader{Store: m, Rules: rs, Tel: tel}
	e, err := rd.Entity(ctx, "o", subject)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"w1", "w2"} {
		if b := before(t, e, id, "p"); b.Known || b.Reason != BeforeCoverageGap || len(b.OneOf) != 0 {
			t.Errorf("%s: %+v, want coverage_gap without candidates", id, b)
		}
	}
	if b := before(t, e, "y", "q"); b.Known || b.Reason != BeforeCoverageGap {
		t.Errorf("y: %+v, want coverage_gap (the stop lies between create and y)", b)
	}
	if b := before(t, e, "z", "q"); !b.Known || b.From != "y" {
		t.Errorf("z: %+v, want known from y (other account, and a stop with events after it, are not gaps)", b)
	}
	all, err := rd.All(ctx, "o")
	if err != nil || len(all) != 3 {
		t.Fatalf("All: %d %v", len(all), err)
	}
	for _, e := range all {
		if e.Subject == subject {
			if b := before(t, e, "w1", "p"); b.Reason != BeforeCoverageGap {
				t.Errorf("All: w1 %+v", b)
			}
		}
	}
}

// A stop and a start in one second read as stop first, so they still make a
// window; a failed stop makes none. A path a row set without its value is a
// coverage gap across the window too.
func TestTrailStopEdges(t *testing.T) {
	cov := covered([2]int{-1000, 100000})
	failed := trailRow("stop-failed", 1, "StopLogging", tenant)
	failed.Outcome, failed.ErrorCode = timeline.OutcomeFailure, "AccessDenied"
	if w, g := cov.AddTrails([][]timeline.Row{{trailRow("start", 3, "StartLogging", tenant), trailRow("stop", 3, "StopLogging", tenant), failed, trailRow("start0", 2, "StartLogging", tenant)}}); w != 1 || g != 1 {
		t.Fatalf("%d windows, %d gaps, want 1 and 1", w, g)
	}
	e := Build("o", subject, []timeline.Row{
		mk("c0", 0, "create"),
		mk("u1", 1, "update", path("p", false)),
		mk("u2", 4, "update", path("p", true)),
		mk("u3", 5, "update", path("p", true)),
	}, cov, rs, nil)
	if b := before(t, e, "u2", "p"); b.Known || b.Reason != BeforeCoverageGap {
		t.Errorf("u2: %+v, want coverage_gap", b)
	}
	if b := before(t, e, "u3", "p"); !b.Known || b.From != "u2" {
		t.Errorf("u3: %+v, want known from u2", b)
	}
}

// A trail stop is a gap only when nothing shows the account was still
// recorded: another trail of the account logging over the whole window, or
// events of the account the stream delivered strictly inside it. A stop
// never followed by a start (or a deleted trail) is open-ended.
func TestTrailStopEvidence(t *testing.T) {
	stop, start := trailRow("stop", 4, "StopLogging", tenant), trailRow("start", 6, "StartLogging", tenant)
	other := func(rows ...timeline.Row) []timeline.Row { return rows }
	for name, c := range map[string]struct {
		trails [][]timeline.Row
		seen   []timeline.Interval
		gap    bool
	}{
		"no evidence":                     {[][]timeline.Row{{stop, start}}, nil, true},
		"other trail logging":             {[][]timeline.Row{{stop, start}, other(trailRowOf("t2", "s2", 1, "StartLogging", tenant))}, nil, false},
		"other trail started at the stop": {[][]timeline.Row{{stop, start}, other(trailRowOf("t2", "s2", 4, "StartLogging", tenant))}, nil, false},
		"other trail stopped inside":      {[][]timeline.Row{{stop, start}, other(trailRowOf("t2", "s2", 1, "StartLogging", tenant), trailRowOf("t2", "x2", 5, "StopLogging", tenant))}, nil, true},
		"other trail started late":        {[][]timeline.Row{{stop, start}, other(trailRowOf("t2", "s2", 5, "StartLogging", tenant))}, nil, true},
		"other account's trail":           {[][]timeline.Row{{stop, start}, other(trailRowOf("t2", "s2", 1, "StartLogging", "222222222222"))}, nil, true},
		"events inside":                   {[][]timeline.Row{{stop, start}}, []timeline.Interval{seenAt(5)}, false},
		"events in the stop's second":     {[][]timeline.Row{{stop, start}}, []timeline.Interval{seenAt(4)}, true},
		"events spanning the window":      {[][]timeline.Row{{stop, start}}, []timeline.Interval{{Stream: seenAt(0).Stream, From: at(3), To: at(7), Status: timeline.CoverageEventsSeen}}, false},
		"open stop, no evidence":          {[][]timeline.Row{{stop}}, nil, true},
		"open stop, events after":         {[][]timeline.Row{{stop}}, []timeline.Interval{seenAt(9)}, false},
		"deleted trail, no evidence":      {[][]timeline.Row{{trailRow("del", 4, "DeleteTrail", tenant)}}, nil, true},
		"deleted trail, other open trail": {[][]timeline.Row{{trailRow("del", 4, "DeleteTrail", tenant)}, other(trailRowOf("t2", "s2", 1, "StartLogging", tenant))}, nil, false},
		"created, events before creation": {[][]timeline.Row{{trailRow("cr", 3, "CreateTrail", tenant), stop, start}}, []timeline.Interval{seenAt(2)}, false},
		"created, no events before":       {[][]timeline.Row{{trailRow("cr", 3, "CreateTrail", tenant), stop, start}}, []timeline.Interval{seenAt(3)}, true},
		"not created in the log":          {[][]timeline.Row{{stop, start}}, []timeline.Interval{seenAt(2)}, true},
		"created, other trail stops after": {[][]timeline.Row{{trailRow("cr", 3, "CreateTrail", tenant), stop, start}, other(trailRowOf("t2", "x2", 5, "StopLogging", tenant))},
			[]timeline.Interval{seenAt(2)}, true},
		"created, other trail stopped before": {[][]timeline.Row{{trailRow("cr", 3, "CreateTrail", tenant), stop, start}, other(trailRowOf("t2", "x2", 1, "StopLogging", tenant))},
			[]timeline.Interval{seenAt(2)}, false},
		"created and open, other stops later": {[][]timeline.Row{{trailRow("cr", 3, "CreateTrail", tenant), stop}, other(trailRowOf("t2", "x2", 50, "StopLogging", tenant))},
			[]timeline.Interval{seenAt(2)}, true},
		"deleted trail, other stops": {[][]timeline.Row{{trailRow("del", 4, "DeleteTrail", tenant)}, other(trailRowOf("t2", "s2", 1, "StartLogging", tenant), trailRowOf("t2", "x2", 8, "StopLogging", tenant))}, nil, true},
	} {
		cov := NewCoverage(append(slices.Clone(c.seen), timeline.Interval{Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: tenant, Region: region, EventClass: "management"},
			From: at(-10), To: at(100), Status: timeline.CoverageBackfilled}))
		cov.AddTrails(c.trails)
		e := Build("o", subject, []timeline.Row{mk("c0", 0, "create"), mk("w", 10, "update", path("p", true))}, cov, rs, nil)
		if b := before(t, e, "w", "p"); (b.Reason == BeforeCoverageGap) != c.gap {
			t.Errorf("%s: %+v, want gap %v", name, b, c.gap)
		}
	}
}

// StopWindows lists each trail's stop windows from the store, for ingest.
func TestStopWindows(t *testing.T) {
	m := store.NewMemory()
	for _, r := range []timeline.Row{trailRow("stop", 4, "StopLogging", tenant), trailRow("start", 6, "StartLogging", tenant), trailRowOf("t2", "del", 8, "DeleteTrail", tenant), mk("c0", 0, "create")} {
		if _, err := m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}); err != nil {
			t.Fatal(err)
		}
	}
	ws, err := StopWindows(ctx, m, "o")
	if err != nil || len(ws) != 2 || ws[0].Open || !ws[1].Open || !ws[0].From.Equal(at(4)) || !ws[0].To.Equal(at(6)) {
		t.Fatalf("%+v %v", ws, err)
	}
	if !ws[0].Inside(at(5)) || ws[0].Inside(at(4)) || ws[0].Inside(at(6)) || !ws[1].Inside(at(99)) {
		t.Error("Inside")
	}
	if _, err := StopWindows(ctx, badStore{subjErr: true}, "o"); err == nil {
		t.Error("subjects error not returned")
	}
	if _, err := StopWindows(ctx, trailErrStore{}, "o"); err == nil {
		t.Error("rows error not returned")
	}
}

func TestReaderTrailRowsError(t *testing.T) {
	rd := &Reader{Store: trailErrStore{}, Rules: rs}
	if _, err := rd.Entity(ctx, "o", subject); err == nil {
		t.Error("a trail's rows failing to load was not an error")
	}
}

type trailErrStore struct{ badStore }

func (trailErrStore) Subjects(context.Context, string) ([]string, error) {
	return []string{"arn:aws:cloudtrail:us-east-1:111111111111:trail/org-trail"}, nil
}

func (trailErrStore) EntityRows(context.Context, string, string) ([]timeline.Row, error) {
	return nil, errors.New("down")
}

// A new bucket has an owner ACL the create record does not show: the ACL's
// before right after the create is known from the create and described as
// the documented default, not as empty. A path the create leaves empty (the
// bucket policy) has no default text.
func TestCreateDefault(t *testing.T) {
	e := Build("o", subject, []timeline.Row{
		mk("c0", 0, "create"),
		mk("a1", 1, "update", path("AccessControlPolicy", true)),
		mk("p1", 2, "update", path("bucketPolicy", true)),
		mk("a2", 3, "update", path("AccessControlPolicy", true)),
	}, all, rs, nil)
	if b := before(t, e, "a1", "AccessControlPolicy"); !b.Known || b.From != "c0" || !strings.Contains(b.Default, "FULL_CONTROL") {
		t.Errorf("ACL after create: %+v, want known from c0 as the owner default", b)
	}
	if b := before(t, e, "p1", "bucketPolicy"); !b.Known || b.From != "c0" || b.Default != "" {
		t.Errorf("policy after create: %+v, want known from c0, empty", b)
	}
	if b := before(t, e, "a2", "AccessControlPolicy"); !b.Known || b.From != "a1" || b.Default != "" {
		t.Errorf("ACL after a1: %+v, want known from a1", b)
	}
}

// pathAfter is a write of path whose after value is the JSON v.
func pathAfter(p, op, v string) opt {
	return func(r *timeline.Row) {
		r.Changed = append(r.Changed, timeline.Changed{Path: p, Op: op, After: []byte(v), AfterKnown: true})
	}
}

// A write of a parent path sets its children: CreateLoginProfile's
// loginProfile sets loginProfile/credential, so the password change after
// it names that row, not the user's create. A collection add of a member
// sets only that member's paths: the status of key B is set by B's create,
// not by the later create of key C.
func TestParentWriteSetsChildBefore(t *testing.T) {
	rows := []timeline.Row{
		mk("u1", 0, "create"),
		mk("u2", 1, "update", path("loginProfile/credential", false)), // no profile yet: as created
		mk("u3", 2, "update", pathAfter("loginProfile", "", "true")),
		mk("u4", 3, "update", path("loginProfile/credential", false)),
		mk("u5", 4, "update", path("loginProfile/credential", false)),
		mk("u6", 5, "update", pathAfter("loginProfile", "", "false")),
		mk("u7", 6, "update", pathAfter("loginProfile", "", "true")),
		mk("u8", 7, "update", path("loginProfile/credential", false)),
		mk("k1", 8, "update", pathAfter("accessKeys", timeline.OpAdd, `"AKIAEXAMPLEB"`)),
		mk("k2", 9, "update", pathAfter("accessKeys", timeline.OpAdd, `"AKIAEXAMPLEC"`)),
		mk("k3", 10, "update", pathAfter("accessKeys/AKIAEXAMPLEB/status", "", `"Inactive"`)),
		mk("k4", 11, "update", pathAfter("accessKeys/AKIAEXAMPLEC/status", "", `"Inactive"`)),
		mk("k5", 12, "update", pathAfter("accessKeys/AKIAEXAMPLEB/status", "", `"Active"`)),
		mk("k6", 13, "update", pathAfter("accessKeys/AKIAEXAMPLED/status", "", `"Active"`)),
	}
	e := Build("o", subject, rows, all, rs, nil)
	cases := []struct {
		id, path string
		known    bool
		from     string
	}{
		{"u2", "loginProfile/credential", true, "u1"},
		{"u4", "loginProfile/credential", false, "u3"}, // set by the profile's create, value not in the log
		{"u5", "loginProfile/credential", false, "u4"}, // its own earlier write
		{"u8", "loginProfile/credential", false, "u7"}, // a new profile replaced the old password
		{"k3", "accessKeys/AKIAEXAMPLEB/status", false, "k1"},
		{"k4", "accessKeys/AKIAEXAMPLEC/status", false, "k2"},
		{"k5", "accessKeys/AKIAEXAMPLEB/status", true, "k3"},
		{"k6", "accessKeys/AKIAEXAMPLED/status", true, "u1"}, // no row added D: the create's initial state
	}
	for _, c := range cases {
		b := before(t, e, c.id, c.path)
		if b.Known != c.known || b.From != c.from {
			t.Errorf("%s %s: before %+v, want known=%v from=%q", c.id, c.path, b, c.known, c.from)
		}
	}
}

// A failed call in the second its entity was deleted or created is placed
// in that lifetime and flagged: the log cannot say whether it ran inside
// it. A failed call with no lifetime around it stays outside, unflagged.
func TestFailedRowAtLifetimeBoundary(t *testing.T) {
	rows := []timeline.Row{
		mk("c1", 0, "create"),
		mk("f1", 0, "update", path("loginProfile", false), failed),
		mk("p1", 1, "update", path("bucketPolicy", true)),
		mk("f2", 1, "update", path("bucketPolicy", true), failed),
		mk("d1", 2, "delete"),
		mk("f3", 2, "update", path("loginProfile", false), failed),
		mk("f4", 3, "update", path("bucketPolicy", true), failed),
		mk("c2", 4, "create"),
		mk("d2", 5, "delete"),
		mk("f5", 5, "update", failed),
	}
	tel := &telemetry.Read{}
	e := Build("o", subject, rows, all, rs, tel)
	first, second := FormatTime(at(0)), FormatTime(at(4))
	for id, want := range map[string]string{"f1": first, "f2": first, "f3": first, "f4": "", "f5": second} {
		if got := incOf(e, id); got != want {
			t.Errorf("%s in %q, want %q", id, got, want)
		}
	}
	for id, want := range map[string]bool{"f1": true, "f2": false, "f3": true, "f4": false, "f5": true, "c1": false, "d1": false} {
		if got := flagged(e, id); got != want {
			t.Errorf("%s flagged %v, want %v", id, got, want)
		}
	}
	if tel.FailedOrderAmbiguous.Load() != 3 || tel.OrderAmbiguous.Load() != 3 || tel.FailedOutsideLifetime.Load() != 1 {
		t.Errorf("counters: failed ambiguous %d, ambiguous %d, outside %d", tel.FailedOrderAmbiguous.Load(), tel.OrderAmbiguous.Load(), tel.FailedOutsideLifetime.Load())
	}
	if inc, err := e.IncarnationAt(at(2), "f3"); err != nil || inc.ID != first {
		t.Errorf("link to the failed row in the delete's second: %v %v", inc, err)
	}
}

// Stop windows come from the logging path's value, not from the verb: since
// rule set v12 StopLogging and StartLogging are update rows that set logging
// to false and true (a row's action is only create, update or delete).
// The windows, and so the gaps, are the same as when the rows carried the
// verbs disable and enable, which states written by rule sets up to v11
// still hold. An update of another trail path, or of logging with no known
// value, neither stops nor starts the trail.
func TestTrailStopFromLoggingPath(t *testing.T) {
	built := func(name string, min int) timeline.Row {
		rec, err := cloudtrail.Parse([]byte(`{"eventVersion":"1.11","eventID":"` + name + `","eventTime":"` + at(min).Format(time.RFC3339) +
			`","eventSource":"cloudtrail.amazonaws.com","eventName":"` + name + `","awsRegion":"us-east-1","recipientAccountId":"` + tenant +
			`","requestParameters":{"name":"org-trail","trailName":"org-trail","eventSelectors":[]}}`))
		if err != nil {
			t.Fatal(err)
		}
		b, errs := rs.Lookup("cloudtrail.amazonaws.com", name).Build(rec, nil)
		if len(errs) != 0 || len(b) != 1 {
			t.Fatalf("%s: %v %v", name, b, errs)
		}
		r := mk(name, min, b[0].Action)
		r.Subject, r.EntityType, r.SourceAction, r.Changed = b[0].Subject, b[0].EntityType, name, b[0].Changes
		return r
	}
	stop, start := built("StopLogging", 4), built("StartLogging", 6)
	if stop.Action != "update" || start.Action != "update" {
		t.Fatalf("StopLogging %s, StartLogging %s: want update", stop.Action, start.Action)
	}
	legacy := func(r timeline.Row, verb string) timeline.Row { r.Action = verb; return r }
	other := built("PutEventSelectors", 5)
	unknown := mk("u", 5, "update", path("logging", false))
	unknown.EntityType = "cloudtrail_trail"
	windows := func(rows ...timeline.Row) []StopWindow { w, _ := trailHistory(rows); return w }
	got := windows(stop, start, other, unknown)
	if len(got) != 1 || !got[0].From.Equal(at(4)) || !got[0].To.Equal(at(6)) || got[0].Open {
		t.Fatalf("rule-set rows: %+v, want one window 4 to 6", got)
	}
	if old := windows(legacy(stop, "disable"), legacy(start, "enable")); !reflect.DeepEqual(old, got) {
		t.Errorf("rows stored with the old verbs: %+v, want %+v", old, got)
	}
	if w := windows(other, unknown); len(w) != 0 {
		t.Errorf("an update of another path or of an unknown logging value made windows %+v", w)
	}
	for _, rows := range [][]timeline.Row{{stop, start}, {legacy(stop, "disable"), legacy(start, "enable")}} {
		if w, g := covered([2]int{-10, 100}).AddTrails([][]timeline.Row{rows}); w != 1 || g != 1 {
			t.Errorf("%s/%s rows: %d windows, %d gaps, want 1 and 1", rows[0].Action, rows[1].Action, w, g)
		}
	}
}

// A no-rule row on a resource that rules also write says nothing of its
// type: the entity keeps the type of the rows with rules, and the no-rule
// row's "*" makes later values unknown.
func TestNoRuleRowKeepsEntityType(t *testing.T) {
	noRule := func(r *timeline.Row) {
		r.EntityType = rules.NoRuleEntityType
		r.Changed = []timeline.Changed{{Path: timeline.AnyPath}}
	}
	rows := []timeline.Row{
		mk("n0", 0, "update", noRule),
		mk("p1", 1, "update", path("bucketPolicy", true)),
		mk("n2", 2, "update", noRule),
		mk("p3", 3, "update", path("bucketPolicy", true)),
	}
	e := Build("o", subject, rows, all, rs, nil)
	if e.EntityType != "s3_bucket" {
		t.Errorf("entity type %q, want s3_bucket", e.EntityType)
	}
	if b := before(t, e, "p3", "bucketPolicy"); b.Known {
		t.Errorf("before of p3 after a no-rule row: %+v, want unknown", b)
	}
	if e := Build("o", subject, rows[:1], all, rs, nil); e.EntityType != rules.NoRuleEntityType {
		t.Errorf("only a no-rule row: type %q", e.EntityType)
	}
}
