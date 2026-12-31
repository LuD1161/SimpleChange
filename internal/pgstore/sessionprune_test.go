package pgstore

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// A change stored while the prune deletes stops it before it deletes the
// session the change uses (storetest.PruneSessionsInterrupted).
func TestPruneSessionsInterrupted(t *testing.T) {
	if testCluster == nil {
		t.Skip("set " + TestDatabaseURLEnv)
	}
	d, _ := migrated(t)
	storetest.PruneSessionsInterrupted(t, d, &testHookBeforeDelete, &pruneBatch)
}

// The deletes go in issue-time slices of about pruneBatch sessions, and a
// slice holds every session of one issue time even when more than a batch
// share it. With batches of two, sessions sharing issue times, kept
// sessions among them and an expiry-less one, the store keeps exactly what
// the in-memory store keeps.
func TestPruneSessionsSlices(t *testing.T) {
	if testCluster == nil {
		t.Skip("set " + TestDatabaseURLEnv)
	}
	defer func(b int) { pruneBatch = b }(pruneBatch)
	pruneBatch = 2
	ctx := context.Background()
	d, _ := migrated(t)
	mem := store.NewMemory()
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	var keys []string
	for i := 0; i < 13; i++ {
		s := storetest.Session(fmt.Sprintf("old-%02d", i), fmt.Sprintf("ASIAOLD%05d", i), 0)
		// Five share the first issue time, three the next, the rest one
		// each.
		switch {
		case i < 5:
			s.IssuedAt = t0
		case i < 8:
			s.IssuedAt = t0.Add(time.Minute)
		default:
			s.IssuedAt = t0.Add(time.Duration(i) * time.Minute)
		}
		if i != 9 {
			s.Expires = s.IssuedAt.Add(time.Hour)
		}
		keys = append(keys, s.AccessKeyID)
		for _, st := range []store.Store{d, mem} {
			if err := st.PutSession(ctx, "o", s); err != nil {
				t.Fatal(err)
			}
		}
	}
	recent := storetest.Session("recent", "ASIARECENT0001", 0)
	recent.IssuedAt = t0.Add(96 * time.Hour)
	recent.Caller = timeline.Actor{AccessKeyID: keys[6]} // keeps old-06 up the chain
	r := storetest.Row("111111111111", "chg", "arn:aws:s3:::example-bucket", 0)
	r.OccurredAt, r.Actor = t0.Add(5*time.Minute), timeline.Actor{AccessKeyID: keys[2]}
	for _, st := range []store.Store{d, mem} {
		if err := st.PutSession(ctx, "o", recent); err != nil {
			t.Fatal(err)
		}
		if _, err := st.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r}); err != nil {
			t.Fatal(err)
		}
	}
	o := store.SessionPruneOptions{Grace: 24 * time.Hour}
	want, err := mem.PruneSessions(ctx, "o", o)
	if err != nil {
		t.Fatal(err)
	}
	got, err := d.PruneSessions(ctx, "o", o)
	if err != nil {
		t.Fatal(err)
	}
	got.Newest = got.Newest.UTC()
	if got.Timing.Batches < 3 {
		t.Errorf("deleted in %d transactions, want one per slice", got.Timing.Batches)
	}
	got.Timing = store.PruneTiming{}
	if got != want || got.Pruned != 11 {
		t.Fatalf("stats\n got %+v\nwant %+v", got, want)
	}
	left := func(s store.Store) []string {
		var out []string
		for _, k := range append(keys, recent.AccessKeyID) {
			ss, err := s.SessionsByKey(ctx, "o", k, time.Time{}, storetest.FarFuture)
			if err != nil {
				t.Fatal(err)
			}
			for _, x := range ss {
				out = append(out, x.EventID)
			}
		}
		sort.Strings(out)
		return out
	}
	if a, b := left(d), left(mem); !reflect.DeepEqual(a, b) {
		t.Fatalf("kept\n got %v\nwant %v", a, b)
	}
}

// PruneSessions reads only the old sessions the planner could keep, with
// small delete batches so the deletes span several issue-time slices
// (storetest.PruneSessionsMatchesMemory).
func TestPruneSessionsMatchesMemory(t *testing.T) {
	if testCluster == nil {
		t.Skip("set " + TestDatabaseURLEnv)
	}
	defer func(b int) { pruneBatch = b }(pruneBatch)
	pruneBatch = 3
	storetest.PruneSessionsMatchesMemory(t, func(t *testing.T) store.Store { d, _ := migrated(t); return d })
}

// Each step of the prune reports a failing read or write instead of
// carrying on (the SQLite store's TestPruneSessionsFailures, with the
// sabotage run as the owner role).
func TestPruneSessionsFailures(t *testing.T) {
	if testCluster == nil {
		t.Skip("set " + TestDatabaseURLEnv)
	}
	ctx := context.Background()
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	build := func(t *testing.T) (*DB, *DB) {
		t.Helper()
		d, db := migrated(t)
		old0 := storetest.Session("old-0", "ASIAOLD0", 0) // chained: its caller is stored inline
		old0.Caller = timeline.Actor{Type: "AssumedRole", AccessKeyID: "ASIAOTHER"}
		old1 := storetest.Session("old-1", "ASIAOLD1", 0)
		old1.SessionARN = "arn:aws:sts::111111111111:assumed-role/svc/old-1"
		old2 := storetest.Session("old-2", "ASIAOLD2", 0)
		recent := storetest.Session("recent-0", "ASIARECENT0", 0)
		recent.Caller = timeline.Actor{Type: "AssumedRole", AccessKeyID: "ASIAOLD0", SourceIdentity: old1.SessionARN}
		sso := storetest.Session("recent-1", "ASIARECENT1", 0)
		sso.Caller = timeline.Actor{Type: "AssumedRole", AccessKeyID: "ASIASSO",
			IssuerARN:        "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef",
			OnBehalfOfUserID: "user-0001", SessionCreatedAt: t0}
		plain := storetest.Session("recent-2", "ASIARECENT2", 0) // its caller goes to the dictionary
		for i, s := range []timeline.Session{old0, old1, old2, recent, sso, plain} {
			s.IssuedAt = t0
			if i >= 3 {
				s.IssuedAt = t0.Add(72 * time.Hour)
			}
			s.Expires = s.IssuedAt.Add(time.Hour)
			if err := d.PutSession(ctx, "o", s); err != nil {
				t.Fatal(err)
			}
		}
		r := storetest.Row("111111111111", "chg-1", "arn:aws:s3:::example-bucket", 0)
		r.OccurredAt = t0.Add(72 * time.Hour)
		if _, err := d.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r}); err != nil {
			t.Fatal(err)
		}
		return d, open(t, db.migrateURL, nil)
	}
	t.Run("healthy", func(t *testing.T) {
		d, _ := build(t)
		st, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{Growth: 0.25})
		if err != nil || st.Pruned != 1 || st.KeptChain != 2 {
			t.Fatalf("%+v %v", st, err)
		}
	})
	const refuse = `CREATE FUNCTION sc_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$; `
	for _, c := range []struct {
		name, sql string
		growth    float64
	}{
		{"no generation table", `DROP TABLE sc_org_generation`, 0},
		{"no sessions view", `DROP VIEW sc_sts_sessions`, 0},
		{"no timeline table", `DROP TABLE sc_timeline_rows CASCADE`, 0},
		{"no prune state table", `DROP TABLE sc_session_prune`, 0.25},
		{"dictionary caller not JSON", `UPDATE sc_session_strings SET value = '{' WHERE (org_id, id) IN (SELECT org_id, caller_ref FROM sc_sessions WHERE caller_ref <> 0)`, 0},
		{"sign-in caller not JSON", `UPDATE sc_sessions SET caller = '{"on_behalf_of_user_id": 1', ingest_seq = nextval('sc_ingest_seq') WHERE access_key_id = 'ASIARECENT1'`, 0},
		{"old caller not JSON", `UPDATE sc_sessions SET caller = '[1]', ingest_seq = nextval('sc_ingest_seq') WHERE access_key_id = 'ASIAOLD0'`, 0},
		{"delete refused", refuse + `CREATE TRIGGER no_delete BEFORE DELETE ON sc_sessions FOR EACH ROW EXECUTE FUNCTION sc_refuse()`, 0},
		{"state write refused", refuse + `CREATE TRIGGER no_state BEFORE INSERT ON sc_session_prune FOR EACH ROW EXECUTE FUNCTION sc_refuse()`, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			d, owner := build(t)
			if _, err := owner.pool.Exec(ctx, c.sql); err != nil {
				t.Fatal(err)
			}
			if st, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{Growth: c.growth}); err == nil {
				t.Fatalf("no error: %+v", st)
			}
		})
	}
}

// A write during the reads stops the prune before its first delete
// (storetest.PruneSessionsInterruptedBeforeDeletes).
func TestPruneSessionsInterruptedBeforeDeletes(t *testing.T) {
	if testCluster == nil {
		t.Skip("set " + TestDatabaseURLEnv)
	}
	d, _ := migrated(t)
	storetest.PruneSessionsInterruptedBeforeDeletes(t, d, &testHookBeforeDelete, &pruneBatch)
}

// db prune, dropping whole months, resets the growth gate
// (storetest.PruneSessionsGateAfterDBPrune).
func TestPruneSessionsGateAfterDBPrune(t *testing.T) {
	if testCluster == nil {
		t.Skip("set " + TestDatabaseURLEnv)
	}
	d, db := migrated(t)
	owner := open(t, db.migrateURL, nil) // dropping months is DDL
	storetest.PruneSessionsGateAfterDBPrune(t, d, func(start time.Time) error {
		_, err := owner.Prune(context.Background(), start, true, 0)
		return err
	})
}
