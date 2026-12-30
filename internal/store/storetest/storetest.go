// Package storetest is the behaviour every store.Store backend must share.
// Run it from each backend's tests: the JSONL-backed store.Memory and the
// Postgres store must give the same results, counts included, for the same
// inputs (ADR-0005).
package storetest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Open returns an empty store for one test.
type Open func(t *testing.T) store.Store

// Options trims the suite for slower backends.
type Options struct {
	// Bulk is the event count of the insert-twice test (10,000 when 0).
	Bulk int
	// NoConcurrency skips the tests that race readers against writers. It
	// is for a test wrapper whose every read reloads the whole store, which
	// makes those tests slow without testing the backend's own locking.
	NoConcurrency bool
}

// Run runs every shared test against the backend open returns.
func Run(t *testing.T, open Open, o Options) {
	if o.Bulk == 0 {
		o.Bulk = 10_000
	}
	tests := []struct {
		name string
		fn   func(*testing.T, store.Store)
	}{
		{"ReplaceEventIdempotent", testReplaceEventIdempotent},
		{"RowKeyIncludesTenant", testRowKeyIncludesTenant},
		{"ReplaceEventRejects", testReplaceEventRejects},
		{"OrderAndSubjects", testOrderAndSubjects},
		{"Coverage", testCoverage},
		{"ConcurrentUse", testConcurrentUse},
		{"NormalizerDowngradeSkipped", testNormalizerDowngradeSkipped},
		{"Sessions", testSessions},
		{"SessionsCallerSliceStable", testSessionsCallerSliceStable},
		{"SessionsByARN", testSessionsByARN},
		{"SessionsByKeyWindow", testSessionsByKeyWindow},
		{"SessionRoles", testSessionRoles},
		{"RowRoundTrip", testRowRoundTrip},
		{"BatchMatchesOneByOne", testBatchMatchesOneByOne},
		{"BatchAllOrNothing", testBatchAllOrNothing},
		{"BatchSessionsOnly", testBatchSessionsOnly},
		{"InsertTwiceDeduplicates", func(t *testing.T, s store.Store) { testInsertTwice(t, s, o.Bulk) }},
		{"TwoWritersNewerWins", testTwoWriters},
		{"DroppedWrites", testDroppedWrites},
		{"PruneSessions", testPruneSessions},
		{"PruneSessionsSkips", testPruneSessionsSkips},
		{"PruneSessionsFewExpired", testPruneSessionsFewExpired},
		{"PruneSessionsSteadyState", testPruneSessionsSteadyState},
		{"RawRecords", testRawRecords},
		{"Unredacted", testUnredacted},
		{"EventRows", testEventRows},
	}
	for _, tc := range tests {
		if o.NoConcurrency && (tc.name == "ConcurrentUse" || tc.name == "TwoWritersNewerWins") {
			continue
		}
		t.Run(tc.name, func(t *testing.T) { tc.fn(t, open(t)) })
	}
}

var ctx = context.Background()

// FarFuture is the upper bound of a session read that means "no upper
// bound": no STS session is issued that late.
var FarFuture = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)

// Row is a minimal synthetic row of org "o" at second sec of 2026-10-25.
func Row(tenant, id, subject string, sec int) timeline.Row {
	return timeline.Row{
		OrgID: "o", Source: timeline.SourceCloudTrail, SourceTenant: tenant, SourceEventID: id, Subject: subject,
		OccurredAt: time.Date(2026, 10, 25, 0, 0, sec, 0, time.UTC), ObservedAt: time.Now().UTC().Truncate(time.Microsecond),
		Outcome: timeline.OutcomeSuccess, Action: "update", NormalizerVersion: "v1",
	}
}

// Session is a minimal synthetic session at second sec of 2026-10-25.
func Session(id, key string, sec int) timeline.Session {
	return timeline.Session{Tenant: "111111111111", EventID: id, Kind: timeline.SessionAssumeRole, AccessKeyID: key,
		IssuedAt: time.Date(2026, 10, 25, 0, 0, sec, 0, time.UTC), Caller: timeline.Actor{SourceIdentity: "caller"}}
}

func testReplaceEventIdempotent(t *testing.T, m store.Store) {
	r := Row("111111111111", "e1", "s", 1)
	k := r.EventKey()
	if res, err := m.ReplaceEvent(ctx, k, "", []timeline.Row{r}); err != nil || res.Written != 1 {
		t.Fatalf("first write %+v %v", res, err)
	}
	// A re-delivery observed later, from another file and mode, is the same fact.
	again := r
	again.ObservedAt, again.RawRef, again.IngestMode = time.Now().Add(time.Hour), "other#L1", timeline.ModeLive
	if res, _ := m.ReplaceEvent(ctx, k, "", []timeline.Row{again}); res.Deduplicated != 1 || res.Written != 0 {
		t.Errorf("re-delivery %+v", res)
	}
	// Re-normalized with a new rule version: replaced, and stale rows of the event removed.
	two := []timeline.Row{r, Row("111111111111", "e1", "s2", 1)}
	if res, _ := m.ReplaceEvent(ctx, k, "", two); res.Written != 1 || res.Deduplicated != 1 {
		t.Errorf("second subject %+v", res)
	}
	v2 := r
	v2.NormalizerVersion = "v2"
	res, _ := m.ReplaceEvent(ctx, k, "", []timeline.Row{v2})
	if res.Replaced != 1 || res.Removed != 1 {
		t.Errorf("re-normalize %+v", res)
	}
	if rows, _ := m.EntityRows(ctx, "o", "s2"); len(rows) != 0 {
		t.Errorf("stale row left: %+v", rows)
	}
	if rows, _ := m.EntityRows(ctx, "o", "s"); len(rows) != 1 || rows[0].NormalizerVersion != "v2" {
		t.Errorf("rows %+v", rows)
	}
	if res, _ := m.ReplaceEvent(ctx, k, "", nil); res.Removed != 1 {
		t.Errorf("empty set did not remove: %+v", res)
	}
	if subs, _ := m.Subjects(ctx, "o"); len(subs) != 0 {
		t.Errorf("subjects left %v", subs)
	}
}

// docs/adr/0003: the row key includes source_tenant, so two tenants that
// reuse an event id never overwrite each other.
func testRowKeyIncludesTenant(t *testing.T, m store.Store) {
	a, b := Row("111111111111", "same-id", "s", 1), Row("222222222222", "same-id", "s", 2)
	for _, r := range []timeline.Row{a, b} {
		must2(t)(m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}))
	}
	rows, _ := m.EntityRows(ctx, "o", "s")
	if len(rows) != 2 || rows[0].SourceTenant == rows[1].SourceTenant {
		t.Fatalf("two tenants with one event id gave %d rows: %+v", len(rows), rows)
	}
}

func testReplaceEventRejects(t *testing.T, m store.Store) {
	r := Row("111111111111", "e1", "s", 1)
	other := Row("111111111111", "e2", "s", 1)
	if _, err := m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{other}); !errors.Is(err, store.ErrBadRows) {
		t.Errorf("foreign row: %v", err)
	}
	if _, err := m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r, r}); !errors.Is(err, store.ErrBadRows) {
		t.Errorf("duplicate subject: %v", err)
	}
	if err := m.PutSession(ctx, "o", timeline.Session{EventID: "e"}); err == nil {
		t.Error("a session without a key was accepted")
	}
}

func testOrderAndSubjects(t *testing.T, m store.Store) {
	for i, sec := range []int{5, 1, 3} {
		r := Row("111111111111", fmt.Sprintf("e%d", i), "s", sec)
		must2(t)(m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}))
	}
	// Same second: the order falls back to event id, compared bytewise.
	for _, id := range []string{"Zb", "a", "B"} {
		r := Row("111111111111", id, "s", 7)
		must2(t)(m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}))
	}
	other := Row("111111111111", "x", "a", 0)
	other.OrgID = "p"
	must2(t)(m.ReplaceEvent(ctx, other.EventKey(), "", []timeline.Row{other}))
	for _, s := range []string{"b", "B", "_"} {
		r := Row("111111111111", "y"+s, s, 0)
		must2(t)(m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}))
	}
	rows, _ := m.EntityRows(ctx, "o", "s")
	if len(rows) != 6 {
		t.Fatalf("%d rows", len(rows))
	}
	for i := 1; i < len(rows); i++ {
		if timeline.Compare(&rows[i-1], &rows[i]) >= 0 {
			t.Fatalf("rows out of order: %v %s then %v %s", rows[i-1].OccurredAt, rows[i-1].SourceEventID, rows[i].OccurredAt, rows[i].SourceEventID)
		}
	}
	if subs, _ := m.Subjects(ctx, "o"); fmt.Sprint(subs) != "[B _ b s]" {
		t.Errorf("subjects %v", subs)
	}
	if subs, _ := m.Subjects(ctx, "p"); len(subs) != 1 || subs[0] != "a" {
		t.Errorf("org p subjects %v", subs)
	}
}

func testCoverage(t *testing.T, m store.Store) {
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	iv := timeline.Interval{Stream: timeline.Stream{Source: "aws.cloudtrail", Tenant: "1", Region: "r", EventClass: "management"}, From: t0, To: t0.Add(time.Hour), Status: timeline.CoverageBackfilled}
	for range 2 {
		must(t, m.AddCoverage(ctx, "o", iv))
	}
	// Another reason is still the same interval.
	same := iv
	same.Reason = "again"
	_ = m.AddCoverage(ctx, "o", same)
	second := iv
	second.Status, second.Region, second.Reason = timeline.CoverageFailed, "", "throttled"
	_ = m.AddCoverage(ctx, "o", second)
	got, _ := m.Coverage(ctx, "o")
	if len(got) != 2 || got[0] != iv || got[1] != second {
		t.Errorf("coverage %+v", got)
	}
	bad := iv
	bad.To = t0.Add(-time.Hour)
	if err := m.AddCoverage(ctx, "o", bad); err == nil {
		t.Error("backwards interval accepted")
	}
	if other, _ := m.Coverage(ctx, "p"); len(other) != 0 {
		t.Errorf("another org sees %d intervals", len(other))
	}
}

func testConcurrentUse(t *testing.T, m store.Store) {
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 50 {
				r := Row("111111111111", fmt.Sprintf("e%d-%d", g, i), fmt.Sprintf("s%d", i%5), i)
				if _, err := m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}); err != nil {
					t.Error(err)
					return
				}
				_, _ = m.EntityRows(ctx, "o", r.Subject)
				_, _ = m.Subjects(ctx, "o")
			}
		})
	}
	wg.Wait()
	if n := countRows(t, m, "o"); n != 400 {
		t.Errorf("%d rows, want 400", n)
	}
}

func countRows(t *testing.T, m store.Store, org string) int {
	t.Helper()
	n := 0
	subs, err := m.Subjects(ctx, org)
	must(t, err)
	for _, s := range subs {
		rows, err := m.EntityRows(ctx, org, s)
		must(t, err)
		n += len(rows)
	}
	return n
}

// Re-normalizing with an older rule set must not overwrite or remove rows a
// newer one wrote, even when the older rules map the event to no rows.
func testNormalizerDowngradeSkipped(t *testing.T, m store.Store) {
	const v3, v2 = "aws.cloudtrail/v3+aaaaaaaaaaaa", "aws.cloudtrail/v2+bbbbbbbbbbbb"
	newer := Row("111111111111", "e1", "s", 1)
	newer.NormalizerVersion = v3
	k := newer.EventKey()
	must2(t)(m.ReplaceEvent(ctx, k, v3, []timeline.Row{newer}))
	older := newer
	older.NormalizerVersion = v2
	older.Action = "delete"
	res, err := m.ReplaceEvent(ctx, k, v2, []timeline.Row{older})
	if err != nil || res.SkippedOlder != 1 || res.Written != 0 {
		t.Errorf("downgrade %+v %v", res, err)
	}
	if res, _ := m.ReplaceEvent(ctx, k, v2, nil); res.SkippedOlder != 1 || res.Removed != 0 {
		t.Errorf("older rules that map the event to no rows removed newer rows: %+v", res)
	}
	other := Row("111111111111", "e1", "s2", 1)
	other.NormalizerVersion = v2
	if res, _ := m.ReplaceEvent(ctx, k, v2, []timeline.Row{older, other}); res.SkippedOlder != 1 {
		t.Errorf("a downgrade that adds a subject must skip the whole event: %+v", res)
	}
	if rows, _ := m.EntityRows(ctx, "o", "s"); len(rows) != 1 || rows[0].NormalizerVersion != v3 || rows[0].Action != newer.Action {
		t.Errorf("newer row overwritten: %+v", rows)
	}
	if rows, _ := m.EntityRows(ctx, "o", "s2"); len(rows) != 0 {
		t.Errorf("skipped event still wrote %+v", rows)
	}
	if _, err := m.ReplaceEvent(ctx, k, v3, []timeline.Row{older}); !errors.Is(err, store.ErrBadRows) {
		t.Errorf("a row whose version is not the given one was accepted: %v", err)
	}
	same := newer
	same.NormalizerVersion = "aws.cloudtrail/v3+cccccccccccc"
	same.Action = "delete"
	if res, _ := m.ReplaceEvent(ctx, k, same.NormalizerVersion, []timeline.Row{same}); res.SkippedOlder != 0 || res.Replaced != 1 {
		t.Errorf("same rule version, other content: %+v", res)
	}
	if res, _ := m.ReplaceEvent(ctx, k, "aws.cloudtrail/v4+d", nil); res.Removed != 1 {
		t.Errorf("a newer rule set that maps the event to no rows must remove: %+v", res)
	}
}

func testSessions(t *testing.T, m store.Store) {
	for _, s := range []timeline.Session{Session("e2", "ASIAEXAMPLEB", 2), Session("e1", "ASIAEXAMPLEA", 1), Session("e1", "ASIAEXAMPLEA", 1)} {
		must(t, m.PutSession(ctx, "o", s))
	}
	full := Session("e3", "ASIAEXAMPLEC", 3)
	full.Expires = full.IssuedAt.Add(time.Hour)
	full.RoleARN, full.SessionName, full.SessionARN = "arn:aws:iam::111111111111:role/example-role", "person@example.com", "arn:aws:sts::111111111111:assumed-role/example-role/person@example.com"
	full.Provider, full.Subject, full.Kind = "arn:aws:iam::111111111111:saml-provider/example", "person@example.com", timeline.SessionSAML
	full.Caller = timeline.Actor{SourceIdentity: "arn:aws:iam::111111111111:user/example-user", Type: "IAMUser", Evidence: []string{"userIdentity.arn"}}
	must(t, m.PutSession(ctx, "o", full))
	got, err := sessionsOf(m, "o", "ASIAEXAMPLEA", "ASIAEXAMPLEB", "ASIAEXAMPLEC")
	must(t, err)
	if len(got) != 3 || got[0].EventID != "e1" || got[1].EventID != "e2" {
		t.Fatalf("sessions %+v", got)
	}
	if a, b := mustJSON(t, got[2]), mustJSON(t, full); a != b {
		t.Errorf("session round trip:\n got %s\nwant %s", a, b)
	}
	if other, _ := sessionsOf(m, "other", "ASIAEXAMPLEA", "ASIAEXAMPLEB", "ASIAEXAMPLEC"); len(other) != 0 {
		t.Errorf("another org sees %d sessions", len(other))
	}
}

// A later change to the store must not show through a slice a caller of
// SessionsByKey holds.
func testSessionsCallerSliceStable(t *testing.T, m store.Store) {
	for _, s := range []timeline.Session{Session("e1", "ASIAEXAMPLEA", 1), Session("e3", "ASIAEXAMPLEC", 3)} {
		must(t, m.PutSession(ctx, "o", s))
	}
	lent, _ := sessionsOf(m, "o", "ASIAEXAMPLEA", "ASIAEXAMPLEC")
	for _, s := range []timeline.Session{Session("e1", "ASIAEXAMPLEZ", 1), Session("e0", "ASIAEXAMPLE0", 0)} {
		must(t, m.PutSession(ctx, "o", s))
	}
	if len(lent) != 2 || lent[0].AccessKeyID != "ASIAEXAMPLEA" || lent[1].EventID != "e3" {
		t.Errorf("lent slice changed under its holder: %+v", lent)
	}
	got, _ := sessionsOf(m, "o", "ASIAEXAMPLEA", "ASIAEXAMPLEC", "ASIAEXAMPLEZ", "ASIAEXAMPLE0")
	if len(got) != 3 || got[0].EventID != "e0" || got[1].AccessKeyID != "ASIAEXAMPLEZ" || got[2].EventID != "e3" {
		t.Errorf("sessions %+v", got)
	}
}

// testSessionsByARN: the sessions of one session ARN, any access key, in
// the issue-time window, sorted as SessionsByKey sorts; a re-delivery
// replaces its session under the ARN too, and another org sees nothing.
func testSessionsByARN(t *testing.T, m store.Store) {
	const arnA, arnB = "arn:aws:sts::111111111111:assumed-role/exec/sess-a", "arn:aws:sts::111111111111:assumed-role/exec/sess-b"
	mk := func(id, key, arn string, sec int) timeline.Session {
		s := Session(id, key, sec)
		s.SessionARN = arn
		return s
	}
	for _, s := range []timeline.Session{mk("e1", "ASIAEXAMPLEA", arnA, 1), mk("e2", "ASIAEXAMPLEB", arnA, 2), mk("e3", "ASIAEXAMPLEC", arnB, 3),
		mk("e4", "ASIAEXAMPLED", "", 4)} {
		must(t, m.PutSession(ctx, "o", s))
	}
	ids := func(from, to time.Time, arn string) string {
		ss, err := m.SessionsByARN(ctx, "o", arn, from, to)
		must(t, err)
		var out []string
		for _, s := range ss {
			out = append(out, s.EventID)
		}
		return strings.Join(out, " ")
	}
	t1, t2 := Session("", "", 1).IssuedAt, Session("", "", 2).IssuedAt
	for _, c := range []struct {
		from, to  time.Time
		arn, want string
	}{
		{time.Time{}, FarFuture, arnA, "e1 e2"}, {t2, FarFuture, arnA, "e2"}, {time.Time{}, t1, arnA, "e1"},
		{time.Time{}, FarFuture, arnB, "e3"}, {time.Time{}, FarFuture, "", ""}, {time.Time{}, FarFuture, "arn:aws:sts::111111111111:assumed-role/exec/none", ""},
	} {
		if got := ids(c.from, c.to, c.arn); got != c.want {
			t.Errorf("%s [%v, %v]: %q, want %q", c.arn, c.from, c.to, got, c.want)
		}
	}
	// A re-delivery of e1 under another ARN moves it.
	must(t, m.PutSession(ctx, "o", mk("e1", "ASIAEXAMPLEA", arnB, 1)))
	if got := ids(time.Time{}, FarFuture, arnA); got != "e2" {
		t.Errorf("after re-delivery %s: %q", arnA, got)
	}
	if got := ids(time.Time{}, FarFuture, arnB); got != "e1 e3" {
		t.Errorf("after re-delivery %s: %q", arnB, got)
	}
	if other, _ := m.SessionsByARN(ctx, "other", arnA, time.Time{}, FarFuture); len(other) != 0 {
		t.Errorf("another org sees %d sessions", len(other))
	}
}

// sessionsOf lists, oldest first, the sessions of org that issued keys.
// No store read lists every session any more, so the suite names the keys.
func sessionsOf(m store.Store, org string, keys ...string) ([]timeline.Session, error) {
	var out []timeline.Session
	for _, k := range keys {
		ss, err := m.SessionsByKey(ctx, org, k, time.Time{}, FarFuture)
		if err != nil {
			return nil, err
		}
		out = append(out, ss...)
	}
	slices.SortFunc(out, store.CompareSessions)
	return out, nil
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	must(t, err)
	return string(b)
}

// FullRow fills every field of a row, raw JSON numbers in changed.after
// included, so a backend that drops or rewrites a field shows it.
func FullRow(id, subject string, at time.Time) timeline.Row {
	return timeline.Row{
		OrgID: "o", Subject: subject, EntityKey: "aws:s3:bucket:" + subject, EntityType: "aws.s3.bucket",
		Source: timeline.SourceCloudTrail, SourceTenant: "111111111111", SourceRegion: "us-east-1", SourceEventID: id,
		EventClass: "management", OccurredAt: at, ObservedAt: at.Add(90 * time.Second),
		Outcome: timeline.OutcomeFailure, ErrorCode: "AccessDenied", Action: "update", SourceAction: "s3:PutBucketPolicy",
		Changed: []timeline.Changed{
			{Path: "policy", After: json.RawMessage(`{"n":1e5,"s":"x"}`), AfterKnown: true},
			{Path: "tags.k", Op: timeline.OpRemove},
			{Path: "secret", After: json.RawMessage(`{"secret":true,"len":8}`), AfterKnown: true, Secret: true},
		},
		Actor: timeline.Actor{SourceIdentity: "arn:aws:iam::111111111111:user/example-user", Type: "IAMUser", AssertedIdentity: "s",
			IssuerARN: "arn:aws:iam::111111111111:role/example-role", OnBehalfOfUserID: "u-1", IdentityStoreARN: "arn:aws:identitystore::111111111111:identitystore/d-1",
			Evidence: []string{"userIdentity.arn"}, AccessKeyID: "AKIAEXAMPLE", UserName: "example-user", IdentityProvider: "p", ConsoleSignal: timeline.ConsoleUserAgent},
		Related: []string{"arn:aws:iam::111111111111:user/example-user"}, SubjectPath: "/service/", SubjectFrom: timeline.SubjectFromErrorMessage,
		CausationID: "c-1", RawRef: "file.jsonl#L3", NormalizerVersion: "aws.cloudtrail/v12+abc", IngestMode: timeline.ModeLive,
	}
}

func testRowRoundTrip(t *testing.T, m store.Store) {
	r := FullRow("e1", "arn:aws:s3:::example-bucket", time.Date(2024, 2, 29, 23, 59, 59, 0, time.UTC))
	must2(t)(m.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r}))
	bare := Row("111111111111", "e2", "arn:aws:s3:::example-bucket", 0)
	must2(t)(m.ReplaceEvent(ctx, bare.EventKey(), "", []timeline.Row{bare}))
	got, err := m.EntityRows(ctx, "o", r.Subject)
	if err != nil || len(got) != 2 {
		t.Fatalf("rows %v %v", got, err)
	}
	if a, b := mustJSON(t, got[0]), mustJSON(t, r); a != b {
		t.Errorf("row round trip:\n got %s\nwant %s", a, b)
	}
	if a, b := mustJSON(t, got[1]), mustJSON(t, bare); a != b {
		t.Errorf("bare row round trip:\n got %s\nwant %s", a, b)
	}
}

// script is a sequence of events that exercises every count: new rows,
// re-deliveries, replacements, removals, downgrades and an event that
// appears twice in one batch.
func script() []store.EventBatch {
	const v1, v2 = "aws.cloudtrail/v1+a", "aws.cloudtrail/v2+b"
	ev := func(id, version string, subjects ...string) store.EventBatch {
		b := store.EventBatch{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: id}, Version: version}
		for _, s := range subjects {
			r := Row("111111111111", id, s, len(id))
			r.NormalizerVersion = version
			b.Rows = append(b.Rows, r)
		}
		return b
	}
	sess := ev("s1", v1)
	sess.SessionsOnly, sess.Sessions = true, []timeline.Session{Session("s1", "ASIAEXAMPLEA", 1)}
	withSession := ev("e5", v2, "x")
	withSession.Sessions = []timeline.Session{Session("e5", "ASIAEXAMPLEB", 5)}
	return []store.EventBatch{
		ev("e1", v1, "a", "b"), ev("e2", v1, "a"), ev("e1", v1, "a", "b"), // re-delivery inside the batch
		ev("e1", v2, "a"),                    // replace a, remove b
		ev("e2", v1),                         // remove all of e2
		ev("e3", v2, "c"), ev("e3", v1, "c"), // downgrade skipped
		sess, withSession, ev("e1", v2, "a", "d"),
	}
}

// One batch gives the same results and the same stored state as the same
// events one by one.
func testBatchMatchesOneByOne(t *testing.T, m store.Store) {
	events := script()
	got, err := m.ReplaceEvents(ctx, events)
	must(t, err)
	ref := store.NewMemory()
	for i, b := range events {
		var want store.Result
		for _, s := range b.Sessions {
			_ = ref.PutSession(ctx, b.Key.Org, s)
		}
		if !b.SessionsOnly {
			want, _ = ref.ReplaceEvent(ctx, b.Key, b.Version, b.Rows)
		}
		if got[i] != want {
			t.Errorf("event %d (%s): %+v, want %+v", i, b.Key.EventID, got[i], want)
		}
	}
	assertSameState(t, m, ref, "o", "ASIAEXAMPLEA", "ASIAEXAMPLEB")
	// The whole script again: everything is a re-delivery or a skip.
	again, err := m.ReplaceEvents(ctx, events)
	must(t, err)
	want, _ := ref.ReplaceEvents(ctx, events)
	for i := range again {
		if again[i] != want[i] {
			t.Errorf("second pass, event %d: %+v, want %+v", i, again[i], want[i])
		}
	}
	assertSameState(t, m, ref, "o", "ASIAEXAMPLEA", "ASIAEXAMPLEB")
}

func assertSameState(t *testing.T, got, want store.Store, org string, keys ...string) {
	t.Helper()
	gs, _ := got.Subjects(ctx, org)
	ws, _ := want.Subjects(ctx, org)
	if fmt.Sprint(gs) != fmt.Sprint(ws) {
		t.Fatalf("subjects %v, want %v", gs, ws)
	}
	for _, s := range ws {
		g, _ := got.EntityRows(ctx, org, s)
		w, _ := want.EntityRows(ctx, org, s)
		if a, b := mustJSON(t, g), mustJSON(t, w); a != b {
			t.Errorf("rows of %s:\n got %s\nwant %s", s, a, b)
		}
	}
	g, _ := sessionsOf(got, org, keys...)
	w, _ := sessionsOf(want, org, keys...)
	if a, b := mustJSON(t, g), mustJSON(t, w); a != b {
		t.Errorf("sessions:\n got %s\nwant %s", a, b)
	}
}

// A batch with one bad event stores nothing, and the error names the event.
func testBatchAllOrNothing(t *testing.T, m store.Store) {
	good := Row("111111111111", "good", "a", 1)
	bad := Row("111111111111", "bad", "b", 2)
	foreign := Row("111111111111", "elsewhere", "b", 2)
	batch := []store.EventBatch{
		{Key: good.EventKey(), Rows: []timeline.Row{good}, Sessions: []timeline.Session{Session("good", "ASIAEXAMPLEA", 1)}},
		{Key: bad.EventKey(), Rows: []timeline.Row{foreign}},
	}
	_, err := m.ReplaceEvents(ctx, batch)
	var ee *store.EventError
	if !errors.As(err, &ee) || ee.EventID != "bad" || !errors.Is(err, store.ErrBadRows) {
		t.Fatalf("error %v, want one naming event bad", err)
	}
	if n := countRows(t, m, "o"); n != 0 {
		t.Errorf("%d rows stored from a failed batch", n)
	}
	if s, _ := sessionsOf(m, "o", "ASIAEXAMPLEA"); len(s) != 0 {
		t.Errorf("%d sessions stored from a failed batch", len(s))
	}
	badSession := []store.EventBatch{{Key: good.EventKey(), SessionsOnly: true, Sessions: []timeline.Session{{EventID: "x"}}}}
	if _, err := m.ReplaceEvents(ctx, badSession); !errors.As(err, &ee) {
		t.Errorf("a session without a key: %v", err)
	}
	if res, err := m.ReplaceEvents(ctx, nil); err != nil || len(res) != 0 {
		t.Errorf("empty batch: %v %v", res, err)
	}
}

// A sessions-only entry stores its sessions and leaves the event's rows.
func testBatchSessionsOnly(t *testing.T, m store.Store) {
	r := Row("111111111111", "e1", "a", 1)
	must2(t)(m.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}))
	res, err := m.ReplaceEvents(ctx, []store.EventBatch{{Key: r.EventKey(), SessionsOnly: true, Sessions: []timeline.Session{Session("e1", "ASIAEXAMPLEA", 1)}}})
	if err != nil || len(res) != 1 || res[0] != (store.Result{}) {
		t.Fatalf("%+v %v", res, err)
	}
	if rows, _ := m.EntityRows(ctx, "o", "a"); len(rows) != 1 {
		t.Errorf("sessions-only entry touched rows: %+v", rows)
	}
	if s, _ := sessionsOf(m, "o", "ASIAEXAMPLEA"); len(s) != 1 {
		t.Errorf("sessions %+v", s)
	}
}

// Bulk is n events spread over many months, in batches of 500.
func Bulk(n int, version string) [][]store.EventBatch {
	var out [][]store.EventBatch
	base := time.Date(2023, 1, 15, 0, 0, 0, 0, time.UTC)
	for start := 0; start < n; start += 500 {
		var batch []store.EventBatch
		for i := start; i < min(n, start+500); i++ {
			id := fmt.Sprintf("bulk-%06d", i)
			r := Row("111111111111", id, fmt.Sprintf("arn:aws:s3:::example-%d", i%97), 0)
			r.OccurredAt = base.Add(time.Duration(i) * 3 * time.Hour)
			r.NormalizerVersion = version
			batch = append(batch, store.EventBatch{Key: r.EventKey(), Version: version, Rows: []timeline.Row{r}})
		}
		out = append(out, batch)
	}
	return out
}

// Idempotent insert: the same events inserted twice give one row each, and
// the second pass is all deduplicated.
func testInsertTwice(t *testing.T, m store.Store, n int) {
	sum := func() store.Result {
		var tot store.Result
		for _, batch := range Bulk(n, "aws.cloudtrail/v1+a") {
			res, err := m.ReplaceEvents(ctx, batch)
			must(t, err)
			for _, r := range res {
				tot.Written += r.Written
				tot.Deduplicated += r.Deduplicated
				tot.Replaced += r.Replaced
				tot.Removed += r.Removed
			}
		}
		return tot
	}
	if first := sum(); first.Written != n || first.Deduplicated != 0 {
		t.Errorf("first pass %+v", first)
	}
	if second := sum(); second.Written != 0 || second.Deduplicated != n || second.Replaced != 0 {
		t.Errorf("second pass %+v", second)
	}
	if got := countRows(t, m, "o"); got != n {
		t.Errorf("%d rows, want %d", got, n)
	}
}

// Two writers with different rule versions on the same events, at once:
// the newer rules win every event, whichever writer got there first, and
// the counts add up.
func testTwoWriters(t *testing.T, m store.Store) {
	const n = 1000
	const v2, v3 = "aws.cloudtrail/v2+b", "aws.cloudtrail/v3+c"
	var res [2][]store.Result
	var wg sync.WaitGroup
	for w, v := range []string{v2, v3} {
		wg.Go(func() {
			for _, batch := range Bulk(n, v) {
				r, err := m.ReplaceEvents(ctx, batch)
				if err != nil {
					t.Error(err)
					return
				}
				res[w] = append(res[w], r...)
			}
		})
	}
	wg.Wait()
	if len(res[0]) != n || len(res[1]) != n {
		t.Fatalf("results %d %d", len(res[0]), len(res[1]))
	}
	for i := range n {
		older, newer := res[0][i], res[1][i]
		if newer.Written != 1 || newer.SkippedOlder != 0 || older.Written+older.SkippedOlder != 1 || newer.Replaced != older.Written {
			t.Fatalf("event %d: older %+v newer %+v", i, older, newer)
		}
	}
	subs, _ := m.Subjects(ctx, "o")
	total := 0
	for _, s := range subs {
		rows, _ := m.EntityRows(ctx, "o", s)
		for _, r := range rows {
			if r.NormalizerVersion != v3 {
				t.Fatalf("row %s kept %s", r.SourceEventID, r.NormalizerVersion)
			}
		}
		total += len(rows)
	}
	if total != n {
		t.Errorf("%d rows, want %d", total, n)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// must2 checks the error of a call that also returns a value.
func must2(t *testing.T) func(any, error) {
	return func(_ any, err error) {
		t.Helper()
		must(t, err)
	}
}

// dropped is a synthetic dropped write at second sec of 2026-10-25.
func dropped(src, name, reason string, sec int) *store.Dropped {
	return &store.Dropped{EventSource: src, EventName: name, Region: "us-east-1", Reason: reason,
		OccurredAt: time.Date(2026, 10, 25, 0, 0, sec, 0, time.UTC)}
}

// docs/adr/0012: a write that produced no row is stored once per event, a
// batch that writes rows for the event removes it, and an older rule set
// never undoes a newer one.
func testDroppedWrites(t *testing.T, m store.Store) {
	key := func(id string) timeline.EventKey {
		return timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: id}
	}
	const v13, v14 = "aws.cloudtrail/v13+aa", "aws.cloudtrail/v14+bb"
	batch := []store.EventBatch{
		{Key: key("d1"), Version: v13, Dropped: dropped("ec2.amazonaws.com", "RebootInstances", "failed", 1)},
		{Key: key("d2"), Version: v13, Dropped: dropped("ec2.amazonaws.com", "RebootInstances", "failed", 2)},
		{Key: key("d3"), Version: v13, Dropped: dropped("kms.amazonaws.com", "ScheduleKeyDeletion", "readonly_unknown", 3)},
		{Key: key("d4"), Version: v13, Dropped: dropped("a.amazonaws.com", "Zeta", "aws_service_event", 4)},
		{Key: key("d5"), Version: v13, Dropped: dropped("a.amazonaws.com", "Alpha", "no_row_built", 5)},
	}
	res, err := m.ReplaceEvents(ctx, batch)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range res {
		if r.DroppedChanged != 1 || r.Written+r.Removed+r.SkippedOlder != 0 {
			t.Errorf("entry %d: %+v", i, r)
		}
	}
	// Read twice: stored once, nothing changed.
	res, err = m.ReplaceEvents(ctx, batch)
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range res {
		if r != (store.Result{}) {
			t.Errorf("re-read entry %d changed: %+v", i, r)
		}
	}
	s, err := m.DroppedWrites(ctx, "o", 2)
	if err != nil {
		t.Fatal(err)
	}
	if s.Total != 5 || s.CallNames != 4 || s.Reasons["failed"] != 2 || s.Reasons["readonly_unknown"] != 1 ||
		s.Reasons["aws_service_event"] != 1 || s.Reasons["no_row_built"] != 1 {
		t.Errorf("summary %+v", s)
	}
	// Most first, then source and name: a.amazonaws.com Alpha before Zeta.
	want := []store.DroppedCall{{EventSource: "ec2.amazonaws.com", EventName: "RebootInstances", Count: 2},
		{EventSource: "a.amazonaws.com", EventName: "Alpha", Count: 1}}
	if !slices.Equal(s.Calls, want) {
		t.Errorf("top calls %+v, want %+v", s.Calls, want)
	}
	if s.Since == nil || s.Until == nil || !s.Since.Equal(time.Date(2026, 10, 25, 0, 0, 1, 0, time.UTC)) ||
		!s.Until.Equal(time.Date(2026, 10, 25, 0, 0, 5, 0, time.UTC)) {
		t.Errorf("span %v %v", s.Since, s.Until)
	}
	if all, _ := m.DroppedWrites(ctx, "o", -1); len(all.Calls) != 4 {
		t.Errorf("top -1 kept %d calls, want all 4", len(all.Calls))
	}
	if other, _ := m.DroppedWrites(ctx, "other", 10); other.Total != 0 || other.Since != nil || len(other.Calls) != 0 || other.Calls == nil {
		t.Errorf("another org sees %+v", other)
	}
	// A newer rule set makes a row from d1: the dropped write goes.
	r := Row("111111111111", "d1", "arn:aws:ec2:us-east-1:111111111111:instance/i-0abc", 1)
	r.NormalizerVersion = v14
	res, err = m.ReplaceEvents(ctx, []store.EventBatch{{Key: key("d1"), Version: v14, Rows: []timeline.Row{r}}})
	if err != nil || res[0].Written != 1 || res[0].DroppedChanged != 1 {
		t.Fatalf("rows for a dropped event: %+v %v", res, err)
	}
	// An older rule set reading d1 again does not drop it again.
	res, err = m.ReplaceEvents(ctx, batch[:1])
	if err != nil || res[0].SkippedOlder != 1 || res[0].DroppedChanged != 0 {
		t.Fatalf("older rule set: %+v %v", res, err)
	}
	// A newer rule set's dropped write on d3 is not undone by an older one
	// that makes rows from it either.
	if res, err = m.ReplaceEvents(ctx, []store.EventBatch{{Key: key("d3"), Version: v14,
		Dropped: dropped("kms.amazonaws.com", "ScheduleKeyDeletion", "failed", 3)}}); err != nil || res[0].DroppedChanged != 1 {
		t.Fatalf("newer dropped: %+v %v", res, err)
	}
	r3 := Row("111111111111", "d3", "arn:aws:kms:us-east-1:111111111111:key/k1", 3)
	r3.NormalizerVersion = v13
	if res, err = m.ReplaceEvents(ctx, []store.EventBatch{{Key: key("d3"), Version: v13, Rows: []timeline.Row{r3}}}); err != nil || res[0].SkippedOlder != 1 {
		t.Fatalf("older rows over a newer dropped write: %+v %v", res, err)
	}
	// ReplaceEvent (one event, no dropped write) clears one too.
	r5 := Row("111111111111", "d5", "arn:aws:a::111111111111:thing", 5)
	if _, err := m.ReplaceEvent(ctx, key("d5"), "", []timeline.Row{r5}); err != nil {
		t.Fatal(err)
	}
	s, _ = m.DroppedWrites(ctx, "o", -1)
	if s.Total != 3 || s.Reasons["failed"] != 2 || s.Reasons["readonly_unknown"] != 0 || s.Reasons["no_row_built"] != 0 {
		t.Errorf("after rows: %+v", s)
	}
	// A dropped write with rows, or sessions-only, or without its call, is refused.
	for _, b := range []store.EventBatch{
		{Key: key("x1"), Dropped: dropped("s", "n", "failed", 1), Rows: []timeline.Row{Row("111111111111", "x1", "s", 1)}},
		{Key: key("x2"), Dropped: dropped("s", "n", "failed", 1), SessionsOnly: true},
		{Key: key("x3"), Dropped: dropped("", "n", "failed", 1)},
		{Key: key("x4"), Dropped: dropped("s", "n", "", 1)},
	} {
		if _, err := m.ReplaceEvents(ctx, []store.EventBatch{b}); err == nil {
			t.Errorf("accepted %+v", b)
		}
	}
	// A dropped write that replaces stale rows of its event removes them.
	r6 := Row("111111111111", "d6", "arn:aws:a::111111111111:six", 6)
	if _, err := m.ReplaceEvent(ctx, key("d6"), "", []timeline.Row{r6}); err != nil {
		t.Fatal(err)
	}
	if res, err = m.ReplaceEvents(ctx, []store.EventBatch{{Key: key("d6"), Dropped: dropped("a.amazonaws.com", "Six", "failed", 6)}}); err != nil ||
		res[0].Removed != 1 || res[0].DroppedChanged != 1 {
		t.Fatalf("dropped over rows: %+v %v", res, err)
	}
	if rows, _ := m.EntityRows(ctx, "o", r6.Subject); len(rows) != 0 {
		t.Errorf("stale row left: %+v", rows)
	}
}

// rawOf is a raw record for a batch; the store takes its key from the entry.
func rawOf(rec, ref string) *store.RawRecord {
	return &store.RawRecord{OccurredAt: time.Date(2026, 10, 25, 0, 0, 1, 0, time.UTC), RawRef: ref,
		Record: json.RawMessage(rec), Bytes: len(rec)}
}

// docs/adr/0015: one redacted record per event with rows, deduplicated on
// the event key, gone with the event's last row, never beside a dropped
// write or a session-only record, and never another org's.
func testRawRecords(t *testing.T, m store.Store) {
	const v1, v2 = "aws.cloudtrail/v1+aa", "aws.cloudtrail/v2+bb"
	row := func(tenant, id, subject string) timeline.Row {
		r := Row(tenant, id, subject, 1)
		r.NormalizerVersion = v1
		return r
	}
	ra := row("111111111111", "e1", "arn:aws:s3:::example-a")
	ka := ra.EventKey()
	// Key order and spacing are the record's own: the store keeps the bytes.
	const rec1 = `{"eventID":"e1","b":1,"a":{"z":"x","password":{"secret":true,"len":8,"fp":"fp:0000000000000000"}}}`
	res, err := m.ReplaceEvents(ctx, []store.EventBatch{{Key: ka, Version: v1, Rows: []timeline.Row{ra}, Raw: rawOf(rec1, "in.jsonl#L1")}})
	if err != nil || res[0].Written != 1 {
		t.Fatalf("write %+v %v", res, err)
	}
	got, err := m.RawRecords(ctx, "o", "e1")
	if err != nil || len(got) != 1 {
		t.Fatalf("read %+v %v", got, err)
	}
	want := store.RawRecord{Key: ka, OccurredAt: time.Date(2026, 10, 25, 0, 0, 1, 0, time.UTC), RawRef: "in.jsonl#L1",
		Record: json.RawMessage(rec1), Bytes: len(rec1)}
	if mustJSON(t, got[0]) != mustJSON(t, want) || string(got[0].Record) != rec1 {
		t.Errorf("read back\n got %s\nwant %s", mustJSON(t, got[0]), mustJSON(t, want))
	}

	// Read again from another file: the rows and the record are the same,
	// so the first place it was read stays.
	res, err = m.ReplaceEvents(ctx, []store.EventBatch{{Key: ka, Version: v1, Rows: []timeline.Row{ra}, Raw: rawOf(rec1, "s3://example-bucket/k.json.gz#4")}})
	if err != nil || res[0].Written != 0 || res[0].Deduplicated != 1 {
		t.Fatalf("re-read %+v %v", res, err)
	}
	if got, _ = m.RawRecords(ctx, "o", "e1"); len(got) != 1 || got[0].RawRef != "in.jsonl#L1" {
		t.Errorf("re-read replaced the record: %+v", got)
	}
	// A changed copy (a new rule set redacts more) replaces it.
	const rec2 = `{"eventID":"e1","b":1,"a":{"simplechange_redacted":"value not stored"}}`
	if _, err = m.ReplaceEvents(ctx, []store.EventBatch{{Key: ka, Version: v1, Rows: []timeline.Row{ra}, Raw: rawOf(rec2, "in2.jsonl#L9")}}); err != nil {
		t.Fatal(err)
	}
	if got, _ = m.RawRecords(ctx, "o", "e1"); len(got) != 1 || string(got[0].Record) != rec2 || got[0].RawRef != "in2.jsonl#L9" {
		t.Errorf("changed copy: %+v", got)
	}
	// A summary (ADR-0017) replaces a copy, and says that it is one; a copy
	// replaces the summary again.
	const short = `{"sourceIPAddress":"192.0.2.1","requestParameters":{"a":1}}`
	sum := rawOf(short, "/logs/in.jsonl#L1")
	sum.Summary = true
	moved, piped, reworded := *sum, *sum, *sum
	moved.RawRef = "/moved/in.jsonl#L1"
	piped.RawRef = "stdin#L1"
	reworded.RawRef, reworded.Record = "stdin#L1", json.RawMessage(`{"sourceIPAddress":"192.0.2.2"}`)
	for i, step := range []struct {
		raw *store.RawRecord
		ref string
	}{{sum, sum.RawRef}, {&moved, moved.RawRef}, {&piped, moved.RawRef}, {&reworded, moved.RawRef}} {
		if _, err = m.ReplaceEvents(ctx, []store.EventBatch{{Key: ka, Version: v1, Rows: []timeline.Row{ra}, Raw: step.raw}}); err != nil {
			t.Fatal(err)
		}
		if got, _ = m.RawRecords(ctx, "o", "e1"); len(got) != 1 || got[0].RawRef != step.ref || string(got[0].Record) != string(step.raw.Record) {
			t.Errorf("pointer step %d: %+v, want %s", i, got, step.ref)
		}
	}
	for _, step := range []*store.RawRecord{sum, rawOf(rec2, "in2.jsonl#L9")} {
		if _, err = m.ReplaceEvents(ctx, []store.EventBatch{{Key: ka, Version: v1, Rows: []timeline.Row{ra}, Raw: step}}); err != nil {
			t.Fatal(err)
		}
		if got, _ = m.RawRecords(ctx, "o", "e1"); len(got) != 1 || string(got[0].Record) != string(step.Record) || got[0].Summary != step.Summary || got[0].RawRef != step.RawRef {
			t.Errorf("summary %v: %+v", step.Summary, got)
		}
	}
	// Rows without a record leave the stored one.
	if _, err = m.ReplaceEvents(ctx, []store.EventBatch{{Key: ka, Version: v1, Rows: []timeline.Row{ra}}}); err != nil {
		t.Fatal(err)
	}
	if got, _ = m.RawRecords(ctx, "o", "e1"); len(got) != 1 {
		t.Errorf("rows without a record removed it: %+v", got)
	}
	// An older rule set changes nothing, the record included.
	old := ra
	old.NormalizerVersion = "aws.cloudtrail/v0+cc"
	if res, _ = m.ReplaceEvents(ctx, []store.EventBatch{{Key: ka, Version: old.NormalizerVersion, Rows: []timeline.Row{old}, Raw: rawOf(rec1, "x#1")}}); res[0].SkippedOlder != 1 {
		t.Errorf("older: %+v", res)
	}
	if got, _ = m.RawRecords(ctx, "o", "e1"); len(got) != 1 || string(got[0].Record) != rec2 {
		t.Errorf("older rule set changed the record: %+v", got)
	}

	// The same event id in another account is another record; reads are
	// sorted by source, then account.
	rb := row("222222222222", "e1", "arn:aws:s3:::example-b")
	if _, err = m.ReplaceEvents(ctx, []store.EventBatch{{Key: rb.EventKey(), Version: v1, Rows: []timeline.Row{rb}, Raw: rawOf(`{"eventID":"e1"}`, "")}}); err != nil {
		t.Fatal(err)
	}
	if got, _ = m.RawRecords(ctx, "o", "e1"); len(got) != 2 || got[0].Key.Tenant != "111111111111" || got[1].Key.Tenant != "222222222222" || got[1].RawRef != "" {
		t.Errorf("two accounts: %+v", got)
	}
	// Another org, and an id with no record, read nothing.
	for _, q := range [][2]string{{"other", "e1"}, {"o", "e9"}, {"", "e1"}} {
		if got, err := m.RawRecords(ctx, q[0], q[1]); err != nil || len(got) != 0 {
			t.Errorf("RawRecords(%q, %q) = %+v %v", q[0], q[1], got, err)
		}
	}
	// Another org's event with the same key is that org's alone.
	ro := ra
	ro.OrgID = "other"
	if _, err = m.ReplaceEvents(ctx, []store.EventBatch{{Key: ro.EventKey(), Version: v1, Rows: []timeline.Row{ro}, Raw: rawOf(`{"org":"other"}`, "")}}); err != nil {
		t.Fatal(err)
	}
	if got, _ = m.RawRecords(ctx, "o", "e1"); len(got) != 2 || string(got[0].Record) != rec2 {
		t.Errorf("another org's write reached org o: %+v", got)
	}
	if got, _ = m.RawRecords(ctx, "other", "e1"); len(got) != 1 || string(got[0].Record) != `{"org":"other"}` {
		t.Errorf("other org: %+v", got)
	}

	// A newer rule set that maps the event to no rows removes the record,
	// and so does a dropped write that replaces the rows.
	if res, _ = m.ReplaceEvents(ctx, []store.EventBatch{{Key: ka, Version: v2}}); res[0].Removed != 1 {
		t.Errorf("remove: %+v", res)
	}
	if res, _ = m.ReplaceEvents(ctx, []store.EventBatch{{Key: rb.EventKey(), Version: v2, Dropped: dropped("s3.amazonaws.com", "PutBucketAcl", "failed", 1)}}); res[0].Removed != 1 {
		t.Errorf("dropped over rows: %+v", res)
	}
	if got, _ = m.RawRecords(ctx, "o", "e1"); len(got) != 0 {
		t.Errorf("records outlived their rows: %+v", got)
	}
	if got, _ = m.RawRecords(ctx, "other", "e1"); len(got) != 1 {
		t.Errorf("org o's removal reached another org: %+v", got)
	}
	// ReplaceEvent (no record) removes it too when the event loses its rows.
	rc := row("111111111111", "e3", "arn:aws:s3:::example-c")
	must2(t)(m.ReplaceEvents(ctx, []store.EventBatch{{Key: rc.EventKey(), Version: v1, Rows: []timeline.Row{rc}, Raw: rawOf(`{}`, "")}}))
	must2(t)(m.ReplaceEvent(ctx, rc.EventKey(), v2, nil))
	if got, _ = m.RawRecords(ctx, "o", "e3"); len(got) != 0 {
		t.Errorf("ReplaceEvent left a record without rows: %+v", got)
	}

	// A record is refused beside a dropped write, a session-only record, no
	// rows, or when it is not JSON; the batch writes nothing.
	rx := row("111111111111", "x1", "arn:aws:s3:::example-x")
	kx := rx.EventKey()
	for _, b := range []store.EventBatch{
		{Key: kx, Version: v1, Raw: rawOf(`{}`, "")},
		{Key: kx, Version: v1, SessionsOnly: true, Raw: rawOf(`{}`, "")},
		{Key: kx, Version: v1, Dropped: dropped("s", "n", "failed", 1), Raw: rawOf(`{}`, "")},
		{Key: kx, Version: v1, Rows: []timeline.Row{rx}, Raw: rawOf(`{"a":`, "")},
		{Key: kx, Version: v1, Rows: []timeline.Row{rx}, Raw: rawOf(``, "")},
	} {
		if _, err := m.ReplaceEvents(ctx, []store.EventBatch{{Key: rc.EventKey(), Version: v1, Rows: []timeline.Row{rc}}, b}); err == nil {
			t.Errorf("accepted %+v", b)
		}
	}
	if rows, _ := m.EntityRows(ctx, "o", rc.Subject); len(rows) != 0 {
		t.Errorf("a refused batch wrote: %+v", rows)
	}
}

// An unredacted row and raw copy (ingest --no-redact) keep their marker,
// and the same event stored again redacted replaces both: the marker is
// part of what makes a row or a copy different.
func testUnredacted(t *testing.T, m store.Store) {
	const v = "aws.cloudtrail/v1+aa"
	r := Row("111111111111", "u1", "arn:aws:s3:::example-u", 1)
	r.NormalizerVersion = v
	r.Unredacted = true
	k := r.EventKey()
	const rec = `{"eventID":"u1","requestParameters":{"password":"example-not-a-secret"}}`
	raw := rawOf(rec, "in.jsonl#L1")
	raw.Unredacted = true
	if _, err := m.ReplaceEvents(ctx, []store.EventBatch{{Key: k, Version: v, Rows: []timeline.Row{r}, Raw: raw}}); err != nil {
		t.Fatal(err)
	}
	rows, err := m.EntityRows(ctx, "o", r.Subject)
	if err != nil || len(rows) != 1 || !rows[0].Unredacted {
		t.Fatalf("unredacted row read back: %+v %v", rows, err)
	}
	got, err := m.RawRecords(ctx, "o", "u1")
	if err != nil || len(got) != 1 || !got[0].Unredacted || string(got[0].Record) != rec {
		t.Fatalf("unredacted copy read back: %+v %v", got, err)
	}
	// The same event, redacted: row and copy are replaced, marker cleared.
	red := r
	red.Unredacted = false
	raw2 := rawOf(rec, "in.jsonl#L1")
	res, err := m.ReplaceEvents(ctx, []store.EventBatch{{Key: k, Version: v, Rows: []timeline.Row{red}, Raw: raw2}})
	if err != nil || res[0].Written != 1 {
		t.Fatalf("redacted rewrite: %+v %v", res, err)
	}
	if rows, _ = m.EntityRows(ctx, "o", r.Subject); len(rows) != 1 || rows[0].Unredacted {
		t.Errorf("redacted rewrite kept the row marker: %+v", rows)
	}
	if got, _ = m.RawRecords(ctx, "o", "u1"); len(got) != 1 || got[0].Unredacted {
		t.Errorf("redacted rewrite kept the copy marker: %+v", got)
	}
}

// EventRows hands every row of the org over in event order, in pages that
// never split an event, across more than one database page: an event of
// three rows sits on the first page boundary, ids and tenants tie on time
// and compare bytewise ("B" before "a", "e10" before "e9"), and another
// org's rows stay out.
func testEventRows(t *testing.T, m store.Store) {
	var all []timeline.Row
	var batch []store.EventBatch
	add := func(rows ...timeline.Row) {
		all = append(all, rows...)
		batch = append(batch, store.EventBatch{Key: rows[0].EventKey(), Rows: rows})
		if len(batch) == 500 {
			if _, err := m.ReplaceEvents(ctx, batch); err != nil {
				t.Fatal(err)
			}
			batch = nil
		}
	}
	n := store.EventPageRows + 200
	for i := range n {
		sec := i / 4 // four events a second: ties on time
		id := fmt.Sprintf("e%d", i)
		if i == store.EventPageRows-2 {
			add(Row("111111111111", id, "s-c", sec), Row("111111111111", id, "s-a", sec), Row("111111111111", id, "s-b", sec))
			continue
		}
		add(Row("111111111111", id, "s", sec))
	}
	add(Row("222222222222", "e0", "s", 0))
	add(Row("111111111111", "B", "s", 0), Row("111111111111", "B", "S", 0))
	add(Row("111111111111", "a", "s", 0))
	other := Row("111111111111", "x", "s", 0)
	other.OrgID = "p"
	add(other)
	if _, err := m.ReplaceEvents(ctx, batch); err != nil {
		t.Fatal(err)
	}
	want := slices.DeleteFunc(slices.Clone(all), func(r timeline.Row) bool { return r.OrgID != "o" })
	slices.SortFunc(want, func(a, b timeline.Row) int { return store.CompareEventOrder(&a, &b) })
	var got []timeline.Row
	pages := 0
	if err := m.EventRows(ctx, "o", func(rows []timeline.Row) error {
		pages++
		if len(got) > 0 && len(rows) > 0 && got[len(got)-1].EventKey() == rows[0].EventKey() {
			t.Errorf("event %s split between pages", rows[0].SourceEventID)
		}
		got = append(got, rows...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if pages < 2 {
		t.Errorf("%d pages for %d rows", pages, len(want))
	}
	if len(got) != len(want) {
		t.Fatalf("%d rows, want %d", len(got), len(want))
	}
	for i := range want {
		g, w := &got[i], &want[i]
		if g.Key() != w.Key() || !g.OccurredAt.Equal(w.OccurredAt) {
			t.Fatalf("row %d: %v at %s, want %v at %s", i, g.Key(), g.OccurredAt, w.Key(), w.OccurredAt)
		}
	}
	stop := errors.New("stop")
	if err := m.EventRows(ctx, "o", func([]timeline.Row) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("fn's error: %v", err)
	}
	if err := m.EventRows(ctx, "none", func([]timeline.Row) error { t.Error("rows for an empty org"); return nil }); err != nil {
		t.Error(err)
	}
}
