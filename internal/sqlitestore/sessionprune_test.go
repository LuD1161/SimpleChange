package sqlitestore

import (
	"fmt"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// PruneSessions reads only the old sessions the planner could keep, with
// small delete batches so the deletes span several transactions
// (storetest.PruneSessionsMatchesMemory).
func TestPruneSessionsMatchesMemory(t *testing.T) {
	defer func(b int) { pruneBatch = b }(pruneBatch)
	pruneBatch = 3
	storetest.PruneSessionsMatchesMemory(t, func(t *testing.T) store.Store { return migrated(t, nil) })
}

// The prune builds its list of session ARN pairs once per run. Joined
// inline, SQLite re-reads that JSON list for every old session, so cleanup
// time grows as sessions times referenced ARNs and a database covering more
// than a day effectively hangs. Four times the sessions and four times the
// referenced ARNs together: linear work grows about 4x, quadratic about 16x.
func TestPruneTimeScalesWithSessions(t *testing.T) {
	if testCPUTime() == 0 {
		t.Skip("process CPU time is not available on this platform")
	}
	base := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	const small = 3000
	measure := func(n int) time.Duration {
		d := migrated(t, nil)
		arn := func(i int) string {
			return fmt.Sprintf("arn:aws:sts::111111111111:assumed-role/role%d/s%06d", i%50, i)
		}
		issued := func(i int) time.Time {
			return base.Add(time.Duration(i) * 71 * time.Hour / time.Duration(n))
		}
		batch := make([]store.EventBatch, 0, n+1)
		for i := 0; i < n; i++ {
			id := fmt.Sprintf("s%06d", i)
			batch = append(batch, store.EventBatch{
				Key:          timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: id},
				SessionsOnly: true,
				Sessions: []timeline.Session{{
					Tenant: "111111111111", EventID: id, Kind: timeline.SessionAssumeRole,
					AccessKeyID: fmt.Sprintf("ASIA%012d", i),
					IssuedAt:    issued(i), Expires: issued(i).Add(time.Hour),
					RoleARN:     fmt.Sprintf("arn:aws:iam::111111111111:role/role%d", i%50),
					SessionName: fmt.Sprintf("s%06d", i), SessionARN: arn(i),
				}},
			})
		}
		newest := issued(n-1).AddDate(0, 0, 7)
		batch = append(batch, store.EventBatch{
			Key:          timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: "newest"},
			SessionsOnly: true,
			Sessions: []timeline.Session{{
				Tenant: "111111111111", EventID: "newest", Kind: timeline.SessionAssumeRole,
				AccessKeyID: "ASIANEWEST0000", IssuedAt: newest, Expires: newest.Add(time.Hour),
				RoleARN: "arn:aws:iam::111111111111:role/newest", SessionName: "newest",
				SessionARN: "arn:aws:sts::111111111111:assumed-role/newest/newest",
			}},
		})
		if _, err := d.ReplaceEvents(ctx, batch); err != nil {
			t.Fatal(err)
		}
		// One in ten sessions is named by a stored change.
		for i := 0; i < n; i += 10 {
			row := storetest.Row("111111111111", fmt.Sprintf("c%06d", i), "subj", 0)
			row.OccurredAt = issued(i)
			row.Actor.SourceIdentity = arn(i)
			if _, err := d.ReplaceEvent(ctx, row.EventKey(), row.NormalizerVersion, []timeline.Row{row}); err != nil {
				t.Fatal(err)
			}
		}
		o := store.SessionPruneOptions{Grace: time.Hour, DryRun: true}
		var best time.Duration
		for run := 0; run < 3; run++ {
			before := testCPUTime()
			st, err := d.PruneSessions(ctx, "o", o)
			took := testCPUTime() - before
			if err != nil {
				t.Fatal(err)
			}
			if st.Before != n+1 || st.KeptReferenced != n/10 {
				t.Fatalf("unexpected prune of %d sessions: %+v", n, st)
			}
			if run == 0 || took < best {
				best = took
			}
		}
		return best
	}
	t0 := time.Now()
	one := measure(small)
	four := measure(4 * small)
	t.Logf("prune CPU: %d sessions %v, %d sessions %v (test wall %v)", small, one, 4*small, four, time.Since(t0))
	// Linear is 4x; allow 8x for noise. Quadratic is 16x.
	if four > 8*one+150*time.Millisecond {
		t.Errorf("prune with 4x sessions and referenced ARNs took %v vs %v: cleanup time grows faster than the session count", four, one)
	}
}

// A session prune that frees most of the file gives the space back, so a
// backfill's file does not stay at the size of every session it read.
func TestSessionPruneShrinksFile(t *testing.T) {
	tel := &Telemetry{}
	d := migrated(t, tel)
	old := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	var batch []store.EventBatch
	for i := range 3000 {
		id := fmt.Sprintf("e%05d", i)
		batch = append(batch, store.EventBatch{Key: timeline.EventKey{Org: "o", Source: "aws_cloudtrail", Tenant: "111111111111", EventID: id}, SessionsOnly: true,
			Sessions: []timeline.Session{{Tenant: "111111111111", EventID: id, Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIA" + id, IssuedAt: old, Expires: old.Add(time.Hour),
				RoleARN: "arn:aws:iam::111111111111:role/example", SessionName: id, SessionARN: "arn:aws:sts::111111111111:assumed-role/example/" + id}}})
	}
	last := batch[0]
	last.Key.EventID = "newest"
	s := last.Sessions[0]
	s.EventID, s.AccessKeyID, s.IssuedAt, s.Expires = "newest", "ASIANEWEST", old.AddDate(0, 0, 5), old.AddDate(0, 0, 6)
	last.Sessions = []timeline.Session{s}
	if _, err := d.ReplaceEvents(ctx, append(batch, last)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	before := FileBytes(d.path)
	st, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: time.Hour})
	if err != nil || st.Pruned < 2900 {
		t.Fatalf("%+v %v", st, err)
	}
	if after := FileBytes(d.path); after*2 > before || tel.VacuumedPages.Load() == 0 {
		t.Errorf("file %d -> %d bytes, %d pages vacuumed", before, after, tel.VacuumedPages.Load())
	}
}

// A change stored while the prune deletes stops it before it deletes the
// session the change uses (storetest.PruneSessionsInterrupted).
func TestPruneSessionsInterrupted(t *testing.T) {
	hook, batch := PruneTestHooks()
	storetest.PruneSessionsInterrupted(t, migrated(t, nil), hook, batch)
}

// Each step of the prune reports a failing read or write instead of
// carrying on: a missing table, a stored caller that is not JSON, and
// writes a trigger refuses. Each case starts from the same database, which
// has old sessions (one reached by a recent chained session's key, one by
// its session ARN), a recent Identity Center call, and a change.
func TestPruneSessionsFailures(t *testing.T) {
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	build := func(t *testing.T) *DB {
		t.Helper()
		d := migrated(t, nil)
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
		return d
	}
	t.Run("healthy", func(t *testing.T) {
		st, err := build(t).PruneSessions(ctx, "o", store.SessionPruneOptions{Growth: 0.25})
		if err != nil || st.Pruned != 1 || st.KeptChain != 2 {
			t.Fatalf("%+v %v", st, err)
		}
	})
	for _, c := range []struct {
		name, sql string
		growth    float64
	}{
		{"no timeline table", `DROP TABLE sc_timeline_rows`, 0},
		{"no generation table", `DROP TABLE sc_org_generation`, 0},
		{"no prune state table", `DROP TABLE sc_session_prune`, 0.25},
		{"dictionary caller not JSON", `UPDATE sc_session_strings SET value = '{' WHERE id IN (SELECT caller FROM sc_sessions WHERE typeof(caller) = 'integer')`, 0},
		{"sign-in caller not JSON", `UPDATE sc_sessions SET caller = '{"on_behalf_of_user_id": 1', ingest_seq = (SELECT top + 1 FROM sc_ingest_seq) WHERE access_key_id = 'ASIARECENT1'`, 0},
		{"old caller not JSON", `UPDATE sc_sessions SET caller = '{', ingest_seq = (SELECT top + 1 FROM sc_ingest_seq) WHERE access_key_id = 'ASIAOLD0'`, 0},
		{"no sessions view", `DROP VIEW sc_sts_sessions`, 0},
		{"no session strings", `ALTER TABLE sc_session_strings RENAME TO sc_session_strings_gone`, 0},
		{"delete refused", `CREATE TRIGGER no_delete BEFORE DELETE ON sc_sessions BEGIN SELECT RAISE(ABORT, 'refused'); END`, 0},
		{"state write refused", `CREATE TRIGGER no_state BEFORE INSERT ON sc_session_prune BEGIN SELECT RAISE(ABORT, 'refused'); END`, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := build(t)
			if _, err := d.db.ExecContext(ctx, c.sql); err != nil {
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
	storetest.PruneSessionsInterruptedBeforeDeletes(t, migrated(t, nil), &testHookBeforeDelete, &pruneBatch)
}

// db prune resets the growth gate (storetest.PruneSessionsGateAfterDBPrune):
// it deletes the lowest rowids, so the high-water mark alone would not
// notice.
func TestPruneSessionsGateAfterDBPrune(t *testing.T) {
	d := migrated(t, nil)
	storetest.PruneSessionsGateAfterDBPrune(t, d, func(start time.Time) error {
		_, err := d.Prune(ctx, start, true, 0)
		return err
	})
}
