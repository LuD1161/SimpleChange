package sqlitestore

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

func TestMergeFromFindsCrossPartSessionAndIsIdempotent(t *testing.T) {
	ctx := context.Background()
	dst, left, right := migrated(t, nil), migrated(t, nil), migrated(t, nil)
	old := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)
	used := storetest.Session("session-cross-part", "ASIAEXAMPLECROSS", 0)
	used.IssuedAt, used.Expires = old, old.Add(time.Hour)
	orphan := storetest.Session("session-unreferenced", "ASIAEXAMPLEORPHAN", 0)
	orphan.IssuedAt, orphan.Expires = old, old.Add(time.Hour)
	if err := left.PutSession(ctx, "o", used); err != nil {
		t.Fatal(err)
	}
	if err := left.PutSession(ctx, "o", orphan); err != nil {
		t.Fatal(err)
	}
	webOld := storetest.Session("web-old", "ASIAEXAMPLEWEBOLD", 0)
	webOld.Kind, webOld.RoleARN, webOld.Provider, webOld.IssuedAt = timeline.SessionWebIdentity,
		"arn:aws:iam::111111111111:role/example", "arn:aws:iam::111111111111:oidc-provider/example.invalid", old
	webNew := storetest.Session("web-new", "ASIAEXAMPLEWEBNEW", 0)
	webNew.Kind, webNew.RoleARN, webNew.Provider, webNew.IssuedAt = timeline.SessionWebIdentity,
		webOld.RoleARN, webOld.Provider, old.Add(time.Hour)
	webOld.Expires, webNew.Expires = old.Add(time.Hour), old.Add(2*time.Hour)
	if err := left.PutSession(ctx, "o", webOld); err != nil {
		t.Fatal(err)
	}
	// A later change in the left part that names no session, so the left
	// part's sessions are older than its newest event minus the grace, and
	// only the reference and fallback rules can keep them.
	leftRow := storetest.Row("o", "change-left-part", "resource", 0)
	leftRow.OccurredAt = old.Add(48 * time.Hour)
	if _, err := left.ReplaceEvents(ctx, []store.EventBatch{{Key: leftRow.EventKey(), Version: leftRow.NormalizerVersion,
		Rows: []timeline.Row{leftRow}}}); err != nil {
		t.Fatal(err)
	}

	row := storetest.Row("o", "change-later-part", "resource", 0)
	row.OccurredAt = old.Add(48 * time.Hour)
	row.Actor.AccessKeyID = used.AccessKeyID
	if _, err := right.ReplaceEvents(ctx, []store.EventBatch{{Key: row.EventKey(), Version: row.NormalizerVersion,
		Rows: []timeline.Row{row}, Raw: &store.RawRecord{Key: row.EventKey(), OccurredAt: row.OccurredAt, Record: []byte(`{"eventID":"change-later-part"}`), Bytes: 30}}}); err != nil {
		t.Fatal(err)
	}
	iv := timeline.Interval{Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: "111111111111"},
		From: row.OccurredAt.Add(-time.Hour), To: row.OccurredAt, Status: timeline.CoverageBackfilled}
	if err := right.AddCoverage(ctx, "o", iv); err != nil {
		t.Fatal(err)
	}
	if found, err := left.SessionsByKey(ctx, "o", used.AccessKeyID, time.Time{}, maxTime); err != nil || len(found) != 1 {
		t.Fatalf("fixture session lookup = %d, err %v", len(found), err)
	}
	if err := right.PutSession(ctx, "o", webNew); err != nil {
		t.Fatal(err)
	}

	res, err := dst.MergeFrom(ctx, []*DB{left, right}, 32, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rows != 2 || res.Sessions != 2 || res.RecentSessions != 0 || res.Raw != 1 || res.Coverage != 1 {
		t.Fatalf("merge result = %+v", res)
	}
	got, err := dst.SessionsByKey(ctx, "o", used.AccessKeyID, time.Time{}, time.Now().Add(time.Hour))
	if err != nil || len(got) != 1 {
		t.Fatalf("cross-part session: got %d sessions, err %v", len(got), err)
	}
	got, err = dst.SessionsByKey(ctx, "o", orphan.AccessKeyID, time.Time{}, time.Now().Add(time.Hour))
	if err != nil || len(got) != 0 {
		t.Fatalf("unreferenced old session survived: got %d, err %v", len(got), err)
	}
	got, err = dst.SessionsByKey(ctx, "o", webOld.AccessKeyID, time.Time{}, time.Now().Add(time.Hour))
	if err != nil || len(got) != 0 {
		t.Fatalf("older web-identity fallback survived: got %d, err %v", len(got), err)
	}
	got, err = dst.SessionsByKey(ctx, "o", webNew.AccessKeyID, time.Time{}, time.Now().Add(time.Hour))
	if err != nil || len(got) != 1 {
		t.Fatalf("newer web-identity fallback missing: got %d, err %v", len(got), err)
	}
	if rows, err := dst.EventRowsOf(ctx, row.EventKey()); err != nil || len(rows) != 1 {
		t.Fatalf("merged rows = %d, err %v", len(rows), err)
	}
	if rows, err := dst.EventRowsOf(ctx, leftRow.EventKey()); err != nil || len(rows) != 1 {
		t.Fatalf("merged left rows = %d, err %v", len(rows), err)
	}
	if raw, err := dst.RawRecords(ctx, "o", row.SourceEventID); err != nil || len(raw) != 1 {
		t.Fatalf("merged raw records = %d, err %v", len(raw), err)
	}
	if cov, err := dst.Coverage(ctx, "o"); err != nil || len(cov) != 1 {
		t.Fatalf("merged coverage = %d, err %v", len(cov), err)
	}
	var firstTop int64
	if err := dst.db.QueryRowContext(ctx, `SELECT top FROM sc_ingest_seq`).Scan(&firstTop); err != nil {
		t.Fatal(err)
	}
	var firstRows, firstSessions int64
	_ = dst.db.QueryRowContext(ctx, `SELECT coalesce(max(ingest_seq),0) FROM sc_timeline_rows`).Scan(&firstRows)
	_ = dst.db.QueryRowContext(ctx, `SELECT coalesce(max(ingest_seq),0) FROM sc_sessions`).Scan(&firstSessions)
	if _, err := dst.MergeFrom(ctx, []*DB{left, right}, 32, 0); err != nil {
		t.Fatal(err)
	}
	var secondTop int64
	if err := dst.db.QueryRowContext(ctx, `SELECT top FROM sc_ingest_seq`).Scan(&secondTop); err != nil {
		t.Fatal(err)
	}
	var secondRows, secondSessions int64
	_ = dst.db.QueryRowContext(ctx, `SELECT coalesce(max(ingest_seq),0) FROM sc_timeline_rows`).Scan(&secondRows)
	_ = dst.db.QueryRowContext(ctx, `SELECT coalesce(max(ingest_seq),0) FROM sc_sessions`).Scan(&secondSessions)
	if secondTop != firstTop {
		t.Fatalf("idempotent merge moved ingest sequence from %d to %d (rows %d/%d sessions %d/%d)", firstTop, secondTop, firstRows, secondRows, firstSessions, secondSessions)
	}
}

func TestMergeFromBulkRowsBumpsGeneration(t *testing.T) {
	dst, src := migrated(t, nil), migrated(t, nil)
	row := storetest.Row("o", "bulk-generation", "resource", 0)
	if _, err := src.ReplaceEvents(ctx, []store.EventBatch{{Key: row.EventKey(), Version: row.NormalizerVersion, Rows: []timeline.Row{row}}}); err != nil {
		t.Fatal(err)
	}
	var before int64
	if err := dst.db.QueryRowContext(ctx, `SELECT coalesce(sum(generation), 0) FROM sc_org_generation`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.MergeFrom(ctx, []*DB{src}, 10, 0); err != nil {
		t.Fatal(err)
	}
	var after int64
	if err := dst.db.QueryRowContext(ctx, `SELECT coalesce(sum(generation), 0) FROM sc_org_generation`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after <= before {
		t.Fatalf("merge did not advance total org generation: before %d, after %d", before, after)
	}
}

func TestMergeFromRefusesDifferentSchema(t *testing.T) {
	dst, src := migrated(t, nil), migrated(t, nil)
	if _, err := src.db.ExecContext(ctx, `DELETE FROM schema_migrations`); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.MergeFrom(ctx, []*DB{src}, 10, 0); err == nil {
		t.Fatal("merge accepted a different schema version")
	}
}

func TestMergeFromUsesReplacementPathForExistingEvent(t *testing.T) {
	ctx := context.Background()
	dst, src := migrated(t, nil), migrated(t, nil)
	old := storetest.Row("o", "merge-existing-event", "resource", 0)
	old.Action = "created"
	newer := old
	newer.Action = "updated"
	oldRaw := store.RawRecord{Key: old.EventKey(), OccurredAt: old.OccurredAt, Record: []byte(`{"eventID":"merge-existing-event","version":"old"}`), Bytes: 55}
	newRaw := store.RawRecord{Key: newer.EventKey(), OccurredAt: newer.OccurredAt, Record: []byte(`{"eventID":"merge-existing-event","version":"new"}`), Bytes: 55}
	if _, err := dst.ReplaceEvents(ctx, []store.EventBatch{{Key: old.EventKey(), Version: old.NormalizerVersion, Rows: []timeline.Row{old}, Raw: &oldRaw}}); err != nil {
		t.Fatal(err)
	}
	if _, err := src.ReplaceEvents(ctx, []store.EventBatch{{Key: newer.EventKey(), Version: newer.NormalizerVersion, Rows: []timeline.Row{newer}, Raw: &newRaw}}); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.MergeFrom(ctx, []*DB{src}, 10, 0); err != nil {
		t.Fatal(err)
	}
	gotRows, err := dst.EventRowsOf(ctx, newer.EventKey())
	if err != nil || len(gotRows) != 1 || gotRows[0].Action != "updated" {
		t.Fatalf("merged existing row = %+v, err %v", gotRows, err)
	}
	gotRaw, err := dst.RawRecords(ctx, "o", newer.SourceEventID)
	if err != nil || len(gotRaw) != 1 || string(gotRaw[0].Record) != string(newRaw.Record) {
		t.Fatalf("merged existing raw record = %+v, err %v", gotRaw, err)
	}
}

func TestMergeFromRejectsInvalidInputs(t *testing.T) {
	dst, src := migrated(t, nil), migrated(t, nil)
	for _, tc := range []struct {
		name    string
		sources []*DB
		batch   int
		want    string
	}{
		{"batch size", []*DB{src}, 0, "batch size must be positive"},
		{"no sources", nil, 10, "needs at least one source"},
		{"nil source", []*DB{nil}, 10, "source is nil"},
		{"same file", []*DB{dst}, 10, "same file"},
		{"duplicate source", []*DB{src, src}, 10, "duplicate merge source"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := dst.MergeFrom(ctx, tc.sources, tc.batch, 0); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("merge: %v, want %q", err, tc.want)
			}
		})
	}
	// A destination without its schema is reported before any source is read.
	broken := migrated(t, nil)
	if _, err := broken.db.ExecContext(ctx, `DELETE FROM schema_migrations`); err != nil {
		t.Fatal(err)
	}
	if _, err := broken.MergeFrom(ctx, []*DB{src}, 10, 0); err == nil || !strings.Contains(err.Error(), "destination schema") {
		t.Errorf("destination schema: %v", err)
	}
}

// Dropped writes and rows from every part arrive in small batches, and a
// repeated merge does not duplicate them.
func TestMergeFromCopiesDroppedWrites(t *testing.T) {
	dst, src := migrated(t, nil), migrated(t, nil)
	r1 := storetest.Row("111111111111", "e1", "resource-one", 1)
	r2 := storetest.Row("111111111111", "e2", "resource-two", 2)
	drop := func(sec int) *store.Dropped {
		return &store.Dropped{EventSource: "ec2.amazonaws.com", EventName: "RebootInstances", Region: "us-east-1",
			Reason: "failed", OccurredAt: time.Date(2026, 10, 25, 0, 0, sec, 0, time.UTC)}
	}
	key := func(id string) timeline.EventKey {
		return timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: id}
	}
	if _, err := src.ReplaceEvents(ctx, []store.EventBatch{
		{Key: r1.EventKey(), Version: r1.NormalizerVersion, Rows: []timeline.Row{r1}},
		{Key: r2.EventKey(), Version: r2.NormalizerVersion, Rows: []timeline.Row{r2}},
		{Key: key("d1"), Version: "v1", Dropped: drop(3)},
		{Key: key("d2"), Version: "v1", Dropped: drop(4)},
	}); err != nil {
		t.Fatal(err)
	}
	res, err := dst.MergeFrom(ctx, []*DB{src}, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Events != 2 || res.Rows != 2 || res.Dropped != 2 {
		t.Fatalf("merge result = %+v", res)
	}
	summary, err := dst.DroppedWrites(ctx, "o", -1)
	if err != nil || summary.Total != 2 || len(summary.Calls) != 1 || summary.Calls[0].Count != 2 {
		t.Fatalf("merged dropped writes = %+v, err %v", summary, err)
	}
	if rows, err := dst.EventRowsOf(ctx, r1.EventKey()); err != nil || len(rows) != 1 {
		t.Fatalf("first row = %d, err %v", len(rows), err)
	}
	if rows, err := dst.EventRowsOf(ctx, r2.EventKey()); err != nil || len(rows) != 1 {
		t.Fatalf("second row = %d, err %v", len(rows), err)
	}
	if _, err := dst.MergeFrom(ctx, []*DB{src}, 1, 0); err != nil {
		t.Fatalf("second merge: %v", err)
	}
	if summary, err := dst.DroppedWrites(ctx, "o", -1); err != nil || summary.Total != 2 {
		t.Fatalf("repeated merge duplicated dropped writes: %+v, err %v", summary, err)
	}
}

// A session reached through another session's caller (a chained role
// assumption) is kept as well as the session the change names.
func TestMergeFromFollowsSessionCallerChain(t *testing.T) {
	dst, src := migrated(t, nil), migrated(t, nil)
	base := time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)
	roleB := storetest.Session("role-b", "ASIAEXAMPLEROLEB", 0)
	roleB.IssuedAt, roleB.Expires = base, base.Add(time.Hour)
	roleA := storetest.Session("role-a", "ASIAEXAMPLERULEA", 0)
	roleA.IssuedAt, roleA.Expires = base.Add(time.Minute), base.Add(time.Hour)
	roleA.Caller.AccessKeyID = roleB.AccessKeyID
	if err := src.PutSession(ctx, "o", roleB); err != nil {
		t.Fatal(err)
	}
	if err := src.PutSession(ctx, "o", roleA); err != nil {
		t.Fatal(err)
	}
	row := storetest.Row("111111111111", "chain-change", "resource", 0)
	row.OccurredAt = base.Add(2 * time.Hour)
	row.Actor.AccessKeyID = roleA.AccessKeyID
	if _, err := src.ReplaceEvents(ctx, []store.EventBatch{{Key: row.EventKey(), Version: row.NormalizerVersion,
		Rows: []timeline.Row{row}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.MergeFrom(ctx, []*DB{src}, 1, 0); err != nil {
		t.Fatal(err)
	}
	from, to := base.Add(-time.Hour), base.Add(24*time.Hour)
	for _, s := range []timeline.Session{roleA, roleB} {
		got, err := dst.SessionsByKey(ctx, "o", s.AccessKeyID, from, to)
		if err != nil || len(got) != 1 {
			t.Errorf("session %s: got %d, err %v", s.EventID, len(got), err)
		}
	}
}

// A web-identity fallback session whose caller is another session pulls that
// caller in through the second closure, and a session with no role is not a
// fallback candidate.
func TestMergeFromFollowsWebIdentityCallerChain(t *testing.T) {
	dst, src := migrated(t, nil), migrated(t, nil)
	base := time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)
	caller := storetest.Session("web-caller", "ASIAEXAMPLECALLER", 0)
	caller.IssuedAt, caller.Expires = base, base.Add(time.Hour)
	web := storetest.Session("web-chain", "ASIAEXAMPLEWEBC", 0)
	web.Kind, web.RoleARN, web.Provider = timeline.SessionWebIdentity, "arn:aws:iam::111111111111:role/web", "arn:aws:iam::111111111111:oidc-provider/example.invalid"
	web.IssuedAt, web.Expires = base.Add(time.Minute), base.Add(time.Hour)
	web.Caller.AccessKeyID = caller.AccessKeyID
	noRole := storetest.Session("web-norole", "ASIAEXAMPLENOROLE", 0)
	noRole.Kind, noRole.IssuedAt, noRole.Expires = timeline.SessionWebIdentity, base, base.Add(time.Hour)
	for _, s := range []timeline.Session{caller, web, noRole} {
		if err := src.PutSession(ctx, "o", s); err != nil {
			t.Fatal(err)
		}
	}
	// A row makes the org visible to the merge; it names no session. It is
	// two days later, so no session is recent.
	row := storetest.Row("111111111111", "web-change", "resource", 0)
	row.OccurredAt = base.Add(48 * time.Hour)
	if _, err := src.ReplaceEvents(ctx, []store.EventBatch{{Key: row.EventKey(), Version: row.NormalizerVersion,
		Rows: []timeline.Row{row}}}); err != nil {
		t.Fatal(err)
	}
	res, err := dst.MergeFrom(ctx, []*DB{src}, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Sessions != 2 {
		t.Errorf("merged sessions = %d, want the web-identity session and its caller", res.Sessions)
	}
	for _, s := range []timeline.Session{web, caller} {
		got, err := dst.SessionsByKey(ctx, "o", s.AccessKeyID, base.Add(-time.Hour), base.Add(24*time.Hour))
		if err != nil || len(got) != 1 {
			t.Errorf("session %s: got %d, err %v", s.EventID, len(got), err)
		}
	}
	if got, err := dst.SessionsByKey(ctx, "o", noRole.AccessKeyID, base.Add(-time.Hour), base.Add(24*time.Hour)); err != nil || len(got) != 0 {
		t.Errorf("web-identity session without a role survived: got %d, err %v", len(got), err)
	}
}

// A source session that had not expired a grace before the source's newest
// event is kept with its caller, though no change uses it yet: a change in
// a part merged by a later call may. An older unused session is not.
func TestMergeFromKeepsRecentSessions(t *testing.T) {
	dst, src := migrated(t, nil), migrated(t, nil)
	base := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	caller := storetest.Session("recent-caller", "ASIAEXAMPLERECENTC", 0)
	caller.IssuedAt, caller.Expires = base.Add(-3*24*time.Hour), base.Add(-3*24*time.Hour+time.Hour)
	recent := storetest.Session("recent", "ASIAEXAMPLERECENT", 0)
	recent.IssuedAt, recent.Expires = base.Add(-10*time.Minute), base.Add(50*time.Minute)
	recent.Caller.AccessKeyID = caller.AccessKeyID
	expired := storetest.Session("expired-recently", "ASIAEXAMPLEEXPIRED", 0)
	expired.IssuedAt, expired.Expires = base.Add(-90*time.Minute), base.Add(-30*time.Minute)
	old := storetest.Session("old-unused", "ASIAEXAMPLEOLDUNUSED", 0)
	old.IssuedAt, old.Expires = base.Add(-3*24*time.Hour), base.Add(-3*24*time.Hour+time.Hour)
	for _, s := range []timeline.Session{caller, recent, expired, old} {
		if err := src.PutSession(ctx, "o", s); err != nil {
			t.Fatal(err)
		}
	}
	row := storetest.Row("111111111111", "recent-change", "resource", 0)
	row.OccurredAt = base
	if _, err := src.ReplaceEvents(ctx, []store.EventBatch{{Key: row.EventKey(), Version: row.NormalizerVersion,
		Rows: []timeline.Row{row}}}); err != nil {
		t.Fatal(err)
	}
	res, err := dst.MergeFrom(ctx, []*DB{src}, 10, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if res.Sessions != 3 || res.RecentSessions != 2 {
		t.Errorf("merge result = %+v, want the two recent sessions and a caller", res)
	}
	from, to := base.Add(-4*24*time.Hour), base.Add(24*time.Hour)
	for _, tc := range []struct {
		s    timeline.Session
		want int
	}{{recent, 1}, {caller, 1}, {expired, 1}, {old, 0}} {
		if got, err := dst.SessionsByKey(ctx, "o", tc.s.AccessKeyID, from, to); err != nil || len(got) != tc.want {
			t.Errorf("session %s: got %d, want %d, err %v", tc.s.EventID, len(got), tc.want, err)
		}
	}
	// A grace shorter than the time since a session expired drops it.
	short := migrated(t, nil)
	if res, err := short.MergeFrom(ctx, []*DB{src}, 10, time.Minute); err != nil || res.Sessions != 2 || res.RecentSessions != 1 {
		t.Fatalf("one-minute grace: %+v, err %v", res, err)
	}
}

// Broken stores are refused or reported instead of writing half a merge.
func TestMergeFromReportsBrokenStores(t *testing.T) {
	t.Run("destination staged query", func(t *testing.T) {
		dst, src := migrated(t, nil), migrated(t, nil)
		if _, err := dst.db.ExecContext(ctx, `ALTER TABLE sc_sessions_staged RENAME TO sc_sessions_staged_x`); err != nil {
			t.Fatal(err)
		}
		if _, err := dst.MergeFrom(ctx, []*DB{src}, 10, 0); err == nil || !strings.Contains(err.Error(), "destination staged sessions") {
			t.Errorf("merge: %v", err)
		}
	})
	t.Run("source staged query", func(t *testing.T) {
		dst, src := migrated(t, nil), migrated(t, nil)
		if _, err := src.db.ExecContext(ctx, `ALTER TABLE sc_sessions_staged RENAME TO sc_sessions_staged_x`); err != nil {
			t.Fatal(err)
		}
		if _, err := dst.MergeFrom(ctx, []*DB{src}, 10, 0); err == nil || !strings.Contains(err.Error(), "source staged sessions") {
			t.Errorf("merge: %v", err)
		}
	})
	t.Run("source schema ahead", func(t *testing.T) {
		dst, src := migrated(t, nil), migrated(t, nil)
		if _, err := src.db.ExecContext(ctx, `INSERT INTO schema_migrations (version_id, is_applied) VALUES (29990101000000, true)`); err != nil {
			t.Fatal(err)
		}
		if _, err := dst.MergeFrom(ctx, []*DB{src}, 10, 0); err == nil || !strings.Contains(err.Error(), "differs from destination") {
			t.Errorf("merge: %v", err)
		}
	})
	seed := func(t *testing.T) (*DB, *DB) {
		t.Helper()
		dst, src := migrated(t, nil), migrated(t, nil)
		row := storetest.Row("111111111111", "broken-row", "resource", 0)
		if _, err := src.ReplaceEvents(ctx, []store.EventBatch{{Key: row.EventKey(), Version: row.NormalizerVersion,
			Rows: []timeline.Row{row}}}); err != nil {
			t.Fatal(err)
		}
		return dst, src
	}
	t.Run("source org query", func(t *testing.T) {
		dst, src := seed(t)
		if _, err := src.db.ExecContext(ctx, `ALTER TABLE sc_dropped_writes RENAME TO sc_dropped_writes_x`); err != nil {
			t.Fatal(err)
		}
		if _, err := dst.MergeFrom(ctx, []*DB{src}, 10, 0); err == nil || !strings.Contains(err.Error(), "list organisations") {
			t.Errorf("merge: %v", err)
		}
	})
	t.Run("destination write fails", func(t *testing.T) {
		dst, src := seed(t)
		if _, err := dst.db.ExecContext(ctx, `ALTER TABLE sc_timeline_rows RENAME TO sc_timeline_rows_x`); err != nil {
			t.Fatal(err)
		}
		if _, err := dst.MergeFrom(ctx, []*DB{src}, 10, 0); err == nil || !strings.Contains(err.Error(), "merge rows") {
			t.Errorf("merge: %v", err)
		}
	})
}

func TestMergeFromRefusesStagedSessions(t *testing.T) {
	for _, side := range []string{"source", "destination"} {
		t.Run(side, func(t *testing.T) {
			dst, src := migrated(t, nil), migrated(t, nil)
			staged := src
			if side == "destination" {
				staged = dst
			}
			staged.SetSessionStaging(true)
			s := storetest.Session("staged", "ASIAEXAMPLESTAGED", 0)
			key := timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: "session"}
			if _, err := staged.ReplaceEvents(ctx, []store.EventBatch{{Key: key, SessionsOnly: true, Sessions: []timeline.Session{s}}}); err != nil {
				t.Fatal(err)
			}
			if _, err := dst.MergeFrom(ctx, []*DB{src}, 10, 0); err == nil || !strings.Contains(err.Error(), "staged sessions") {
				t.Fatalf("merge with staged %s sessions: %v", side, err)
			}
			if rows, err := dst.EventRowsOf(ctx, key); err != nil || len(rows) != 0 {
				t.Fatalf("failed merge changed destination rows: %d, %v", len(rows), err)
			}
		})
	}
}

// Sessions that more than one input holds: an unchanged copy is neither
// rewritten nor counted, a changed one is rewritten and the last source
// wins, and a repeated merge writes nothing. More sessions than one upsert
// statement carries exercise the full and the partial statement.
func TestMergeFromSessionCollisions(t *testing.T) {
	dst, first, second := migrated(t, nil), migrated(t, nil), migrated(t, nil)
	base := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	sess := func(id, key string, at time.Duration) timeline.Session {
		s := storetest.Session(id, key, 0)
		s.IssuedAt, s.Expires = base.Add(-at), base.Add(-at+time.Hour)
		return s
	}
	// In the destination and in first, identical: not written again.
	inDest := sess("11111111-1111-4111-8111-111111111111", "ASIAEXAMPLEINDEST", 10*time.Minute)
	// In the destination with another expiry: first's copy replaces it.
	staleDest := sess("stale-dest", "ASIAEXAMPLESTALE", 11*time.Minute)
	staleDestOld := staleDest
	staleDestOld.Expires = staleDest.Expires.Add(time.Hour)
	// In both sources, identical: written once.
	shared := sess("22222222-2222-4222-8222-222222222222", "ASIAEXAMPLESHARED", 12*time.Minute)
	// In both sources, different: written twice, second wins.
	changed := sess("changed", "ASIAEXAMPLECHANGED", 13*time.Minute)
	changedLater := changed
	changedLater.Expires = changed.Expires.Add(30 * time.Minute)
	changedLater.Caller = timeline.Actor{SourceIdentity: "arn:aws:sts::111111111111:assumed-role/example/chained",
		Type: "AssumedRole", AccessKeyID: "ASIAEXAMPLECALLER"}
	for _, s := range []timeline.Session{inDest, staleDestOld} {
		if err := dst.PutSession(ctx, "o", s); err != nil {
			t.Fatal(err)
		}
	}
	bulk := make([]timeline.Session, 0, 2*mergeSessionRows+3)
	for i := range cap(bulk) {
		bulk = append(bulk, sess(fmt.Sprintf("%08x-0000-4000-8000-000000000000", i), fmt.Sprintf("ASIAEXAMPLEBULK%05d", i),
			time.Duration(i)*time.Second))
	}
	fill := func(d *DB, ss ...timeline.Session) {
		t.Helper()
		if _, err := d.ReplaceEvents(ctx, []store.EventBatch{{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail,
			Tenant: ss[0].Tenant, EventID: ss[0].EventID}, SessionsOnly: true, Sessions: ss}}); err != nil {
			t.Fatal(err)
		}
		row := storetest.Row("111111111111", "change-"+ss[0].EventID, "resource", 0)
		row.OccurredAt = base
		if _, err := d.ReplaceEvents(ctx, []store.EventBatch{{Key: row.EventKey(), Version: row.NormalizerVersion,
			Rows: []timeline.Row{row}}}); err != nil {
			t.Fatal(err)
		}
	}
	fill(first, append([]timeline.Session{inDest, staleDest, shared, changed}, bulk...)...)
	fill(second, shared, changedLater)
	genBefore, err := dst.Generation(ctx, "o")
	if err != nil {
		t.Fatal(err)
	}
	res, err := dst.MergeFrom(ctx, []*DB{first, second}, 7, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// first: staleDest, shared, changed and the bulk; second: changedLater.
	want := int64(3 + len(bulk) + 1)
	if res.Sessions != want || res.RecentSessions != want {
		t.Errorf("merge result = %+v, want %d sessions, all recent", res, want)
	}
	for _, tc := range []struct{ want timeline.Session }{{inDest}, {staleDest}, {shared}, {changedLater}, {bulk[0]}, {bulk[len(bulk)-1]}} {
		got, err := dst.SessionsByKey(ctx, "o", tc.want.AccessKeyID, time.Time{}, maxTime)
		if err != nil || len(got) != 1 {
			t.Fatalf("session %s: got %d, err %v", tc.want.EventID, len(got), err)
		}
		if !got[0].Expires.Equal(tc.want.Expires) || got[0].Caller.AccessKeyID != tc.want.Caller.AccessKeyID || got[0].EventID != tc.want.EventID {
			t.Errorf("session %s = %+v, want %+v", tc.want.EventID, got[0], tc.want)
		}
	}
	var n int
	if err := dst.db.QueryRowContext(ctx, `SELECT count(*) FROM sc_sessions`).Scan(&n); err != nil || n != 4+len(bulk) {
		t.Errorf("stored sessions = %d, want %d (err %v)", n, 4+len(bulk), err)
	}
	genAfter, err := dst.Generation(ctx, "o")
	if err != nil || genAfter <= genBefore {
		t.Errorf("generation %d -> %d (err %v): a merge that wrote sessions must bump it", genBefore, genAfter, err)
	}
	again, err := dst.MergeFrom(ctx, []*DB{first, second}, 7, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// The destination holds changedLater, so first rewrites changed and
	// second rewrites changedLater back, as a merge in source order must.
	if again.Sessions != 2 || again.RecentSessions != 2 {
		t.Errorf("repeated merge = %+v, want only the session the two sources disagree on, twice", again)
	}
	once, err := dst.MergeFrom(ctx, []*DB{second}, 7, 24*time.Hour)
	if err != nil || once.Sessions != 0 {
		t.Errorf("merging the last source again = %+v, err %v: want nothing written", once, err)
	}
}
