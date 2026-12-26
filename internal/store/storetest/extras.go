package storetest

import (
	"slices"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// The fixtures of the cursor, account and generation suites. Synthetic:
// the documentation AWS account ids and invented organisations.
const (
	extraAcct  = "111111111111"
	extraAcct2 = "222222222222"
	extraOrg   = "org-a"
	extraOrgB  = "org-b"
	extraSrc   = "aws.cloudtrail"
)

// CursorStore is a store that keeps ingest cursors beside its timeline.
type CursorStore interface {
	store.Store
	store.Cursors
}

// GenerationStore is a store that keeps a per-organisation generation
// beside its timeline.
type GenerationStore interface {
	store.Store
	store.Generation
}

// RunCursors runs the cursor tests against the backend open returns: save,
// replace, list by scope, per-organisation isolation, scope validation,
// and ReplaceEventsCursor committing rows and cursor together.
func RunCursors(t *testing.T, open func(t *testing.T) CursorStore) {
	t.Run("Cursors", func(t *testing.T) { testCursors(t, open(t)) })
	t.Run("ReplaceEventsCursor", func(t *testing.T) { testReplaceEventsCursor(t, open(t)) })
	t.Run("ReplaceEventsCursorRejectsBadScope", func(t *testing.T) { testReplaceEventsCursorBadScope(t, open(t)) })
}

// RunAccounts runs the connected-account tests against the backend open
// returns.
func RunAccounts(t *testing.T, open func(t *testing.T) store.Accounts) {
	t.Run("Accounts", func(t *testing.T) { testAccounts(t, open(t)) })
}

// RunGeneration runs the generation tests against the backend open
// returns: bumps, per-organisation counters, and that only a batch or a
// coverage interval that changed data moves the generation.
func RunGeneration(t *testing.T, open func(t *testing.T) GenerationStore) {
	t.Run("Generation", func(t *testing.T) { testGeneration(t, open(t)) })
	t.Run("GenerationFollowsWrites", func(t *testing.T) { testGenerationFollowsWrites(t, open(t)) })
	t.Run("GenerationOnlyOnChange", func(t *testing.T) { testGenerationOnlyOnChange(t, open(t)) })
}

// Account is a synthetic connected account of org o.
func Account(o, id string, regions ...string) store.Account {
	return store.Account{OrgID: o, AccountID: id, RoleARN: "arn:aws:iam::" + id + ":role/simple-change-read",
		ExternalID: "ext-00000000-0000-4000-8000-000000000001", Regions: regions}
}

func testCursors(t *testing.T, d CursorStore) {
	scope, _ := store.Scope(extraAcct, "us-east-1", "management")
	scope2, _ := store.Scope(extraAcct, "eu-west-1", "data")
	if _, ok, err := d.GetCursor(ctx, extraOrg, extraSrc, scope); err != nil || ok {
		t.Fatalf("missing cursor: %v %v", ok, err)
	}
	at := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	c := store.Cursor{OrgID: extraOrg, Source: extraSrc, Scope: scope, Cursor: `{"next_token":"page-2"}`, UpdatedAt: at}
	if err := d.SaveCursor(ctx, c); err != nil {
		t.Fatal(err)
	}
	c.Cursor, c.LastError, c.UpdatedAt = `{"next_token":"page-3"}`, "ThrottlingException: rate exceeded", at.Add(time.Minute)
	if err := d.SaveCursor(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, ok, err := d.GetCursor(ctx, extraOrg, extraSrc, scope)
	if err != nil || !ok || got.Cursor != c.Cursor || got.LastError != c.LastError || !got.UpdatedAt.Equal(c.UpdatedAt) || got.Scope != scope {
		t.Fatalf("get: %+v %v %v", got, ok, err)
	}
	if err := d.SaveCursor(ctx, store.Cursor{OrgID: extraOrg, Source: extraSrc, Scope: scope2, Cursor: "t0"}); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveCursor(ctx, store.Cursor{OrgID: extraOrgB, Source: extraSrc, Scope: scope, Cursor: "b"}); err != nil {
		t.Fatal(err)
	}
	list, err := d.Cursors(ctx, extraOrg, extraSrc)
	if err != nil || len(list) != 2 || list[0].Scope != scope2 || list[1].Scope != scope || list[0].UpdatedAt.IsZero() {
		t.Errorf("org a cursors: %+v %v", list, err)
	}
	if b, _, _ := d.GetCursor(ctx, extraOrgB, extraSrc, scope); b.Cursor != "b" {
		t.Errorf("org b cursor: %+v", b)
	}
	for _, bad := range []store.Cursor{{Source: extraSrc, Scope: scope}, {OrgID: extraOrg, Source: extraSrc, Scope: extraAcct + "/us-east-1"}, {OrgID: extraOrg, Source: extraSrc, Scope: "x/us-east-1/data"}} {
		if err := d.SaveCursor(ctx, bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

// ReplaceEventsCursor writes a page's rows and the stream's cursor in one
// transaction: after it, both the rows and the cursor are there.
func testReplaceEventsCursor(t *testing.T, d CursorStore) {
	scope, _ := store.Scope(extraAcct, "us-east-1", "management")
	r := Row(extraAcct, "e1", "arn:aws:s3:::example-bucket", 0)
	r.OccurredAt = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	batch := []store.EventBatch{{Key: r.EventKey(), Version: r.NormalizerVersion, Rows: []timeline.Row{r}}}
	cur := store.Cursor{OrgID: "o", Source: extraSrc, Scope: scope, Cursor: `{"oldest":"2026-05-01T12:00:00Z","done":false}`}

	res, err := d.ReplaceEventsCursor(ctx, batch, cur)
	if err != nil {
		t.Fatalf("ReplaceEventsCursor: %v", err)
	}
	if len(res) != 1 || res[0].Written != 1 {
		t.Fatalf("result = %+v, want one written row", res)
	}
	rows, err := d.EntityRows(ctx, "o", "arn:aws:s3:::example-bucket")
	if err != nil || len(rows) != 1 {
		t.Fatalf("EntityRows = %d rows, %v; want 1", len(rows), err)
	}
	got, ok, err := d.GetCursor(ctx, "o", extraSrc, scope)
	if err != nil || !ok || got.Cursor != cur.Cursor {
		t.Fatalf("GetCursor = %+v ok=%v err=%v; want %q", got, ok, err, cur.Cursor)
	}

	// An empty batch still advances the cursor (a page that normalized to
	// nothing records its progress).
	done := store.Cursor{OrgID: "o", Source: extraSrc, Scope: scope, Cursor: `{"oldest":"2026-02-01T00:00:00Z","done":true}`}
	if _, err := d.ReplaceEventsCursor(ctx, nil, done); err != nil {
		t.Fatalf("empty-batch cursor: %v", err)
	}
	got, ok, err = d.GetCursor(ctx, "o", extraSrc, scope)
	if err != nil || !ok || got.Cursor != done.Cursor {
		t.Fatalf("GetCursor after empty batch = %+v ok=%v err=%v; want %q", got, ok, err, done.Cursor)
	}

	// A batch that fails leaves the cursor where it was: the rows and the
	// read position commit together or not at all.
	bad := Row(extraAcct, "e2", "arn:aws:s3:::example-other", 0)
	broken := []store.EventBatch{{Key: bad.EventKey(), Version: bad.NormalizerVersion, Rows: []timeline.Row{bad}},
		{Key: timeline.EventKey{Org: "o", Source: extraSrc, Tenant: extraAcct, EventID: "e3"}, Rows: []timeline.Row{r}}}
	moved := store.Cursor{OrgID: "o", Source: extraSrc, Scope: scope, Cursor: `{"oldest":"2026-01-01T00:00:00Z","done":true}`}
	if _, err := d.ReplaceEventsCursor(ctx, broken, moved); err == nil {
		t.Fatal("a batch with a row of another event was accepted")
	}
	if got, _, _ := d.GetCursor(ctx, "o", extraSrc, scope); got.Cursor != done.Cursor {
		t.Errorf("cursor moved by a failed batch: %q", got.Cursor)
	}
	if rows, _ := d.EntityRows(ctx, "o", "arn:aws:s3:::example-other"); len(rows) != 0 {
		t.Errorf("rows of a failed batch stored: %d", len(rows))
	}
}

// A cursor whose scope is malformed is rejected before anything is
// written, so the batch's rows do not land without a valid cursor.
func testReplaceEventsCursorBadScope(t *testing.T, d CursorStore) {
	r := Row(extraAcct, "e2", "arn:aws:s3:::example-other", 0)
	r.OccurredAt = time.Date(2026, 5, 2, 12, 0, 0, 0, time.UTC)
	batch := []store.EventBatch{{Key: r.EventKey(), Version: r.NormalizerVersion, Rows: []timeline.Row{r}}}
	bad := store.Cursor{OrgID: "o", Source: extraSrc, Scope: "not-a-valid-scope", Cursor: "{}"}
	if _, err := d.ReplaceEventsCursor(ctx, batch, bad); err == nil {
		t.Fatal("ReplaceEventsCursor accepted a malformed scope")
	}
	rows, err := d.EntityRows(ctx, "o", "arn:aws:s3:::example-other")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 0 {
		t.Fatalf("rows written despite the rejected cursor: %d", len(rows))
	}
}

func testAccounts(t *testing.T, d store.Accounts) {
	first := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	a := Account(extraOrg, extraAcct, "us-west-2", "us-east-1", "us-west-2")
	a.ConnectedAt = first
	if ins, err := d.UpsertAccount(ctx, a); err != nil || !ins {
		t.Fatalf("insert: %v %v", ins, err)
	}
	a.Regions, a.ConnectedAt = []string{"eu-central-1"}, first.Add(time.Hour)
	a.ExternalID = "ext-00000000-0000-4000-8000-000000000002"
	if ins, err := d.UpsertAccount(ctx, a); err != nil || ins {
		t.Fatalf("update: %v %v", ins, err)
	}
	if _, err := d.UpsertAccount(ctx, Account(extraOrg, extraAcct2)); err != nil {
		t.Fatal(err)
	}
	// The same account id under another organisation is another row.
	if ins, err := d.UpsertAccount(ctx, Account(extraOrgB, extraAcct, "us-east-1")); err != nil || !ins {
		t.Fatalf("other org: %v %v", ins, err)
	}
	got, err := d.Accounts(ctx, extraOrg)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].AccountID != extraAcct || got[1].AccountID != extraAcct2 {
		t.Fatalf("org a: %+v", got)
	}
	g := got[0]
	if !slices.Equal(g.Regions, []string{"eu-central-1"}) || !g.ConnectedAt.Equal(first) || g.ExternalID != a.ExternalID || g.OrgID != extraOrg {
		t.Errorf("update kept the wrong fields: %+v", g)
	}
	if len(got[1].Regions) != 0 || got[1].Regions == nil {
		t.Errorf("no regions should read as an empty list: %#v", got[1].Regions)
	}
	b, err := d.Accounts(ctx, extraOrgB)
	if err != nil || len(b) != 1 || !slices.Equal(b[0].Regions, []string{"us-east-1"}) {
		t.Errorf("org b: %+v %v", b, err)
	}
	if none, err := d.Accounts(ctx, "org-none"); err != nil || len(none) != 0 {
		t.Errorf("unknown org: %+v %v", none, err)
	}
	// Sorted and deduplicated regions, as given in any order.
	c := Account("org-d", extraAcct, "us-west-2", "eu-west-1", "us-west-2")
	if _, err := d.UpsertAccount(ctx, c); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.Accounts(ctx, "org-d"); len(got) != 1 || !slices.Equal(got[0].Regions, []string{"eu-west-1", "us-west-2"}) {
		t.Errorf("regions not sorted and deduplicated: %+v", got)
	}
	// A zero ConnectedAt is the time of the call.
	before := time.Now().Add(-time.Minute)
	if _, err := d.UpsertAccount(ctx, Account("org-c", extraAcct)); err != nil {
		t.Fatal(err)
	}
	if c, _ := d.Accounts(ctx, "org-c"); len(c) != 1 || c[0].ConnectedAt.Before(before) {
		t.Errorf("default connected_at: %+v", c)
	}
	// Invalid accounts are rejected before the store is touched.
	for _, bad := range []store.Account{
		{AccountID: extraAcct, RoleARN: a.RoleARN, ExternalID: "x"},
		{OrgID: extraOrg, AccountID: "12345", RoleARN: a.RoleARN, ExternalID: "x"},
		{OrgID: extraOrg, AccountID: extraAcct, RoleARN: "not-an-arn", ExternalID: "x"},
		{OrgID: extraOrg, AccountID: extraAcct, RoleARN: a.RoleARN},
	} {
		if _, err := d.UpsertAccount(ctx, bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}

func testGeneration(t *testing.T, d GenerationStore) {
	if g, err := d.Generation(ctx, extraOrg); err != nil || g != 0 {
		t.Fatalf("before any write: %d %v", g, err)
	}
	for want := int64(1); want <= 3; want++ {
		if g, err := d.BumpGeneration(ctx, extraOrg); err != nil || g != want {
			t.Fatalf("bump: %d %v, want %d", g, err, want)
		}
	}
	if g, _ := d.BumpGeneration(ctx, extraOrgB); g != 1 {
		t.Errorf("org b starts at 1, got %d", g)
	}
	if g, err := d.Generation(ctx, extraOrg); err != nil || g != 3 {
		t.Errorf("read: %d %v", g, err)
	}
	if _, err := d.BumpGeneration(ctx, ""); err == nil {
		t.Error("empty org accepted")
	}
}

// One batch bumps once; a new coverage interval bumps once; the same
// interval again bumps nothing.
func testGenerationFollowsWrites(t *testing.T, d GenerationStore) {
	r := Row(extraAcct, "e1", "a", 1)
	if _, err := d.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	iv := timeline.Interval{Stream: timeline.Stream{Source: extraSrc, Tenant: extraAcct}, From: t0, To: t0, Status: timeline.CoverageBackfilled}
	for range 2 {
		if err := d.AddCoverage(ctx, "o", iv); err != nil {
			t.Fatal(err)
		}
	}
	if g, _ := d.Generation(ctx, "o"); g != 2 {
		t.Errorf("generation %d, want 2 (one batch, one new interval)", g)
	}
	if err := d.AddCoverage(ctx, "", iv); err == nil {
		t.Error("empty org accepted")
	}
	if _, err := d.ReplaceEvents(ctx, []store.EventBatch{{Key: timeline.EventKey{EventID: "x"}}}); err == nil {
		t.Error("empty org accepted in a batch")
	}
}

// The generation moves only when a batch changed the org's data: a
// re-delivery of the same rows and sessions bumps nothing, so serve keeps
// its cached pages; a changed session or row bumps once.
func testGenerationOnlyOnChange(t *testing.T, d GenerationStore) {
	r := Row(extraAcct, "e1", "arn:aws:s3:::example-bucket", 0)
	r.OccurredAt = time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	s := Session("s1", "ASIAEXAMPLE", 0)
	batch := []store.EventBatch{
		{Key: r.EventKey(), Rows: []timeline.Row{r}},
		{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: s.Tenant, EventID: s.EventID}, SessionsOnly: true, Sessions: []timeline.Session{s}},
	}
	gen := func() int64 {
		t.Helper()
		g, err := d.Generation(ctx, "o")
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	if _, err := d.ReplaceEvents(ctx, batch); err != nil {
		t.Fatal(err)
	}
	if g := gen(); g != 1 {
		t.Fatalf("generation %d after the first batch", g)
	}
	for range 3 {
		if _, err := d.ReplaceEvents(ctx, batch); err != nil {
			t.Fatal(err)
		}
	}
	if g := gen(); g != 1 {
		t.Errorf("re-deliveries moved the generation to %d", g)
	}
	s.RoleARN = "arn:aws:iam::111111111111:role/example-role"
	batch[1].Sessions = []timeline.Session{s}
	if _, err := d.ReplaceEvents(ctx, batch[1:]); err != nil {
		t.Fatal(err)
	}
	if g := gen(); g != 2 {
		t.Errorf("a changed session left the generation at %d", g)
	}
	r.Action = "delete"
	if _, err := d.ReplaceEvents(ctx, []store.EventBatch{{Key: r.EventKey(), Rows: []timeline.Row{r}}}); err != nil {
		t.Fatal(err)
	}
	if g := gen(); g != 3 {
		t.Errorf("a changed row left the generation at %d", g)
	}
	// Removing the event's rows is a change too.
	if _, err := d.ReplaceEvents(ctx, []store.EventBatch{{Key: r.EventKey()}}); err != nil {
		t.Fatal(err)
	}
	if g := gen(); g != 4 {
		t.Errorf("a removal left the generation at %d", g)
	}
}
