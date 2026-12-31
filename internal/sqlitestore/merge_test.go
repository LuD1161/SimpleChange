package sqlitestore

import (
	"context"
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
	if err := left.PutSession(ctx, "o", webOld); err != nil {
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

	res, err := dst.MergeFrom(ctx, []*DB{left, right}, 32)
	if err != nil {
		t.Fatal(err)
	}
	if res.Rows != 1 || res.Sessions != 2 || res.Raw != 1 || res.Coverage != 1 {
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
	if _, err := dst.MergeFrom(ctx, []*DB{left, right}, 32); err != nil {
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

func TestMergeFromRefusesDifferentSchema(t *testing.T) {
	dst, src := migrated(t, nil), migrated(t, nil)
	if _, err := src.db.ExecContext(ctx, `DELETE FROM schema_migrations`); err != nil {
		t.Fatal(err)
	}
	if _, err := dst.MergeFrom(ctx, []*DB{src}, 10); err == nil {
		t.Fatal("merge accepted a different schema version")
	}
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
			if _, err := dst.MergeFrom(ctx, []*DB{src}, 10); err == nil || !strings.Contains(err.Error(), "staged sessions") {
				t.Fatalf("merge with staged %s sessions: %v", side, err)
			}
			if rows, err := dst.EventRowsOf(ctx, key); err != nil || len(rows) != 0 {
				t.Fatalf("failed merge changed destination rows: %d, %v", len(rows), err)
			}
		})
	}
}
