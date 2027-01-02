package sqlitestore

import (
	"fmt"
	"reflect"
	"slices"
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

// pruneSwapFixture builds a database whose full pass removes more than
// half of its sessions: old sessions, a few named by stored changes, recent
// ones, and a session of another org that must stay.
func pruneSwapFixture(t *testing.T, oldN int) *DB {
	t.Helper()
	d := migrated(t, nil)
	base := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	sessions := make([]timeline.Session, 0, oldN+2)
	for i := range oldN {
		id := fmt.Sprintf("old-%03d", i)
		s := storetest.Session(id, fmt.Sprintf("ASIAOLD%05d", i), 0)
		s.IssuedAt = base.Add(time.Duration(i) * time.Minute)
		s.Expires = s.IssuedAt.Add(time.Hour)
		s.RoleARN = fmt.Sprintf("arn:aws:iam::111111111111:role/role-%d", i%4)
		s.SessionARN = fmt.Sprintf("arn:aws:sts::111111111111:assumed-role/role-%d/%s", i%4, id)
		s.SessionName = id
		sessions = append(sessions, s)
	}
	for i := range 2 {
		id := fmt.Sprintf("recent-%d", i)
		s := storetest.Session(id, fmt.Sprintf("ASIARECENT%05d", i), 0)
		s.IssuedAt = base.Add(72 * time.Hour).Add(time.Duration(i) * time.Minute)
		s.Expires = s.IssuedAt.Add(time.Hour)
		s.RoleARN = fmt.Sprintf("arn:aws:iam::111111111111:role/recent-%d", i)
		s.SessionARN = fmt.Sprintf("arn:aws:sts::111111111111:assumed-role/recent-%d/%s", i, id)
		s.SessionName = id
		sessions = append(sessions, s)
	}
	var batch []store.EventBatch
	for _, s := range sessions {
		batch = append(batch, store.EventBatch{
			Key:          timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: s.Tenant, EventID: s.EventID},
			SessionsOnly: true, Sessions: []timeline.Session{s},
		})
	}
	if _, err := d.ReplaceEvents(ctx, batch); err != nil {
		t.Fatal(err)
	}
	other := storetest.Session("other-recent", "ASIAOTHER000001", 0)
	other.IssuedAt = base.Add(72 * time.Hour)
	other.Expires = other.IssuedAt.Add(time.Hour)
	if err := d.PutSession(ctx, "other", other); err != nil {
		t.Fatal(err)
	}
	// Three old sessions are named by stored changes (access key, session
	// ARN, chained caller), which keeps them and the role markers.
	rows := []timeline.Row{
		storetest.Row("111111111111", "ref-key", "arn:aws:s3:::example-bucket", 0),
		storetest.Row("111111111111", "ref-arn", "arn:aws:s3:::example-bucket", 0),
		storetest.Row("111111111111", "ref-chain", "arn:aws:s3:::example-bucket", 0),
		storetest.Row("111111111111", "newest", "arn:aws:s3:::example-bucket", 0),
	}
	rows[0].OccurredAt = base.Add(time.Minute)
	rows[0].Actor = timeline.Actor{Type: "AssumedRole", AccessKeyID: sessions[1].AccessKeyID}
	rows[1].OccurredAt = base.Add(2 * time.Minute)
	rows[1].Actor = timeline.Actor{Type: "AssumedRole", SourceIdentity: sessions[2].SessionARN}
	rows[2].OccurredAt = base.Add(3 * time.Minute)
	rows[2].Actor = timeline.Actor{Type: "AssumedRole", AccessKeyID: sessions[3].Caller.AccessKeyID}
	rows[3].OccurredAt = base.Add(72 * time.Hour)
	for _, r := range rows {
		if _, err := d.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r}); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func allOrgSessions(t *testing.T, d *DB, org string) []timeline.Session {
	t.Helper()
	var out []timeline.Session
	if err := d.WalkSessions(ctx, org, 1000, func(ss []timeline.Session) error {
		out = append(out, ss...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(out, func(a, b timeline.Session) int {
		if a.AccessKeyID < b.AccessKeyID {
			return -1
		}
		if a.AccessKeyID > b.AccessKeyID {
			return 1
		}
		return 0
	})
	return out
}

func sessionSchemaRows(t *testing.T, d *DB) []string {
	t.Helper()
	rows, err := d.db.QueryContext(ctx, `SELECT type || '|' || name || '|' || coalesce(sql, '') FROM sqlite_schema
WHERE (tbl_name = 'sc_sessions' OR name = 'sc_sts_sessions') AND type IN ('index', 'trigger', 'view') ORDER BY type, name`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// The copy-and-swap path and the batched delete path leave the same
// sessions, the same session view, indexes and triggers, and the same
// prune statistics.
func TestPruneSessionsSwapMatchesDelete(t *testing.T) {
	defer func(swap, batch int) { pruneSwapMinSessions, pruneBatch = swap, batch }(pruneSwapMinSessions, pruneBatch)
	pruneBatch = 7
	run := func(t *testing.T, swap bool) (*DB, store.SessionPruneStats, []timeline.Session, []string) {
		t.Helper()
		d := pruneSwapFixture(t, 80)
		if swap {
			pruneSwapMinSessions = 1
		} else {
			pruneSwapMinSessions = 1 << 30
		}
		st, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		return d, st, allOrgSessions(t, d, "o"), sessionSchemaRows(t, d)
	}
	delDB, delSt, delSessions, delSchema := run(t, false)
	swapDB, swapSt, swapSessions, swapSchema := run(t, true)
	if delSt.Timing.Path != prunePathDelete || swapSt.Timing.Path != prunePathSwap {
		t.Errorf("paths: delete %q, swap %q", delSt.Timing.Path, swapSt.Timing.Path)
	}
	if swapSt.Timing.Batches != 1 || delSt.Timing.Batches < 2 {
		t.Errorf("batches: delete %d, swap %d", delSt.Timing.Batches, swapSt.Timing.Batches)
	}
	if swapSt.Pruned <= swapSt.Before/2 {
		t.Errorf("fixture did not remove more than half: %+v", swapSt)
	}
	dt, st := delSt, swapSt
	dt.Timing, st.Timing = store.PruneTiming{}, store.PruneTiming{}
	if !reflect.DeepEqual(dt, st) {
		t.Errorf("stats differ:\n delete %+v\n swap   %+v", dt, st)
	}
	if !reflect.DeepEqual(delSessions, swapSessions) {
		t.Errorf("left sessions differ: delete %d, swap %d", len(delSessions), len(swapSessions))
	}
	if !slices.Equal(delSchema, swapSchema) {
		t.Errorf("schema differs:\n delete %v\n swap   %v", delSchema, swapSchema)
	}
	for _, d := range []*DB{delDB, swapDB} {
		var n int
		if err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM sc_sts_sessions WHERE org_id = 'o'`).Scan(&n); err != nil {
			t.Fatalf("session view after prune: %v", err)
		}
		if n != len(delSessions) {
			t.Errorf("session view has %d rows, want %d", n, len(delSessions))
		}
		if got := allOrgSessions(t, d, "other"); len(got) != 1 || got[0].AccessKeyID != "ASIAOTHER000001" {
			t.Errorf("other org's sessions changed: %+v", got)
		}
		// The recreated insert trigger refuses a session with a wrong
		// ingest sequence, as before the swap.
		if _, err := d.db.ExecContext(ctx, `INSERT INTO sc_sessions (org, tenant, event_id, issued_at, kind, access_key_id, role, caller, provider, arn_prefix, ingest_seq)
SELECT org, tenant, 'bad-seq', issued_at, kind, 'ASIABADSEQ00001', role, caller, provider, arn_prefix, 999999 FROM sc_sessions LIMIT 1`); err == nil {
			t.Error("a session with a wrong ingest sequence was accepted after prune")
		}
	}
}

// A failure during the copy-and-swap transaction rolls back: the original
// table, sessions, indexes and triggers stay, and the next prune succeeds.
func TestPruneSessionsSwapRollsBack(t *testing.T) {
	defer func(swap int) { pruneSwapMinSessions = swap }(pruneSwapMinSessions)
	pruneSwapMinSessions = 1
	d := pruneSwapFixture(t, 20)
	before := allOrgSessions(t, d, "o")
	beforeSchema := sessionSchemaRows(t, d)
	if _, err := d.db.ExecContext(ctx, `CREATE TABLE sc_sessions_new (x INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if st, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour}); err == nil {
		t.Fatalf("swap did not fail: %+v", st)
	}
	if got := allOrgSessions(t, d, "o"); !reflect.DeepEqual(got, before) {
		t.Errorf("failed swap changed sessions: %d before, %d after", len(before), len(got))
	}
	if got := sessionSchemaRows(t, d); !slices.Equal(got, beforeSchema) {
		t.Errorf("failed swap changed schema:\n before %v\n after  %v", beforeSchema, got)
	}
	var n int
	if err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM sc_sts_sessions WHERE org_id = 'o'`).Scan(&n); err != nil || n != len(before) {
		t.Errorf("session view after failed swap: %d, %v", n, err)
	}
	if _, err := d.db.ExecContext(ctx, `DROP TABLE sc_sessions_new`); err != nil {
		t.Fatal(err)
	}
	st, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour})
	if err != nil || st.Timing.Path != prunePathSwap || st.Pruned != len(before)-len(allOrgSessions(t, d, "o")) {
		t.Errorf("retry after rollback: %+v, %v", st, err)
	}
}

// A write before the swap transaction stops the swap with Interrupted and
// keeps every session; the next prune keeps the session the change names.
func TestPruneSessionsSwapInterrupted(t *testing.T) {
	defer func(swap int, hook func(int)) { pruneSwapMinSessions, testHookBeforeDelete = swap, hook }(pruneSwapMinSessions, testHookBeforeDelete)
	pruneSwapMinSessions = 1
	d := pruneSwapFixture(t, 20)
	before := allOrgSessions(t, d, "o")
	once := false
	testHookBeforeDelete = func(int) {
		if once {
			return
		}
		once = true
		// A stored change names the first old session, and moves the org's
		// generation before the swap transaction starts.
		r := storetest.Row("111111111111", "late-swap", "arn:aws:s3:::example-bucket", 0)
		r.OccurredAt = before[0].IssuedAt.Add(time.Minute)
		r.Actor = timeline.Actor{Type: "AssumedRole", AccessKeyID: before[0].AccessKeyID}
		if _, err := d.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r}); err != nil {
			t.Fatal(err)
		}
	}
	st, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	if !st.Interrupted || st.Pruned != 0 || st.Timing.Path != prunePathSwap {
		t.Fatalf("prune with a write before the swap: %+v", st)
	}
	if got := allOrgSessions(t, d, "o"); len(got) != len(before) {
		t.Fatalf("interrupted swap changed sessions: %d of %d left", len(got), len(before))
	}
	testHookBeforeDelete = nil
	st, err = d.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour})
	if err != nil || st.Interrupted || st.Timing.Path != prunePathSwap || st.KeptReferenced == 0 {
		t.Fatalf("next prune: %+v, %v", st, err)
	}
	if got := allOrgSessions(t, d, "o"); !slices.ContainsFunc(got, func(s timeline.Session) bool { return s.AccessKeyID == before[0].AccessKeyID }) {
		t.Error("the session the late change names was pruned")
	}
}

// swapCheaper at its boundaries: the swap needs at least
// pruneSwapMinSessions removed and removed >= pruneSwapRatio x retained.
func TestSwapCheaperBoundary(t *testing.T) {
	defer func(m int, r float64) { pruneSwapMinSessions, pruneSwapRatio = m, r }(pruneSwapMinSessions, pruneSwapRatio)
	pruneSwapMinSessions, pruneSwapRatio = 1000, 0.5
	for _, c := range []struct {
		removed, retained int
		want              bool
	}{
		{999, 0, false},     // under the minimum, nothing left
		{1000, 0, true},     // at the minimum, nothing left
		{1000, 2000, true},  // exactly the ratio
		{1000, 2001, false}, // one row more to copy
		{999, 1998, false},  // the ratio, under the minimum
		{3_000_000, 6_000_000, true},
		{3_000_000, 6_000_002, false},
		{100_000, 3_010_000, false}, // a small org beside a large one
	} {
		if got := swapCheaper(c.removed, c.retained); got != c.want {
			t.Errorf("swapCheaper(%d, %d) = %v, want %v", c.removed, c.retained, got, c.want)
		}
	}
}

// prunePath counts every org's rows when the org's own counts allow the
// swap, since the copy takes them all: another org's sessions turn the
// same prune from the swap to the batched deletes, and the stats report
// the rows the choice was made on.
func TestPrunePathCountsEveryOrg(t *testing.T) {
	defer func(m int, r float64) { pruneSwapMinSessions, pruneSwapRatio = m, r }(pruneSwapMinSessions, pruneSwapRatio)
	pruneSwapMinSessions, pruneSwapRatio = 1, 1
	run := func(t *testing.T, others int) (store.SessionPruneStats, int) {
		t.Helper()
		d := pruneSwapFixture(t, 40)
		base := time.Date(2026, 10, 4, 0, 0, 0, 0, time.UTC)
		for i := range others {
			s := storetest.Session(fmt.Sprintf("other-%03d", i), fmt.Sprintf("ASIAOTHERX%05d", i), 0)
			s.IssuedAt = base.Add(time.Duration(i) * time.Minute)
			s.Expires = s.IssuedAt.Add(time.Hour)
			if err := d.PutSession(ctx, "other", s); err != nil {
				t.Fatal(err)
			}
		}
		var rows int
		if err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM sc_sessions`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		st, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		return st, rows
	}
	st, rows := run(t, 0)
	if st.Timing.Path != prunePathSwap || st.Timing.PathRetained != rows-st.Pruned || st.Timing.Batches != 1 {
		t.Errorf("one org: %+v (rows %d), want the swap on %d rows left", st.Timing, rows, rows-st.Pruned)
	}
	// Enough sessions of another org that the rows left outnumber those
	// removed: the org alone would still swap.
	others := st.Pruned
	st, rows = run(t, others)
	if st.Pruned <= st.Before-st.Pruned {
		t.Fatalf("fixture: the org alone must allow the swap: %+v", st)
	}
	if st.Timing.Path != prunePathDelete || st.Timing.PathRetained != rows-st.Pruned {
		t.Errorf("with %d sessions of another org: %+v (rows %d), want the deletes on %d rows left", others, st.Timing, rows, rows-st.Pruned)
	}
	// The org's own kept sessions rule the swap out without a count.
	pruneSwapRatio = float64(st.Pruned) + 1
	st, _ = run(t, 0)
	if st.Timing.Path != prunePathDelete || st.Timing.PathRetained != st.Before-st.Pruned {
		t.Errorf("org's own rows rule it out: %+v, want the deletes on the org's %d kept", st.Timing, st.Before-st.Pruned)
	}
}
