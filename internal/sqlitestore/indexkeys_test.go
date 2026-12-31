package sqlitestore

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// indexSessions are sessions whose access keys and session names share
// their last eight characters in pairs, so a lookup must compare the full
// value on the row (ADR-0021), and whose ARNs repeat, as a Lambda
// function's do.
func indexSessions() []timeline.Session {
	base := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	var out []timeline.Session
	for i := range 12 {
		name := fmt.Sprintf("job%d-SUFFIX00", i%3) // three names, one suffix
		if i%4 == 3 {
			name = "fn-repeats" // one name issued again and again
		}
		key := fmt.Sprintf("ASIAEXAMPLE%dSAMETAIL", i%6) // pairs share a key, all share a tail
		out = append(out, timeline.Session{Tenant: "111111111111", EventID: fmt.Sprintf("5c46c069-d64f-44fb-8b7e-efd8bdd6c7%02x", i),
			Kind: timeline.SessionAssumeRole, AccessKeyID: key, IssuedAt: base.Add(time.Duration(i) * time.Minute),
			Expires: base.Add(time.Duration(i)*time.Minute + time.Hour), RoleARN: "arn:aws:iam::111111111111:role/app",
			SessionName: name, SessionARN: "arn:aws:sts::111111111111:assumed-role/app/" + name,
			Caller: timeline.Actor{Type: "AWSService", SourceIdentity: "ecs-tasks.amazonaws.com"}})
	}
	return out
}

// lookups reads every key and ARN of ss over the whole range and over a
// window, as attribution does, and returns what each lookup found.
func lookups(t *testing.T, d *DB, ss []timeline.Session) []string {
	t.Helper()
	var out []string
	w0, w1 := ss[2].IssuedAt, ss[8].IssuedAt
	for _, s := range ss {
		for _, win := range [][2]time.Time{{{}, storetest.FarFuture}, {w0, w1}} {
			k, err := d.SessionsByKey(ctx, "o", s.AccessKeyID, win[0], win[1])
			if err != nil {
				t.Fatal(err)
			}
			a, err := d.SessionsByARN(ctx, "o", s.SessionARN, win[0], win[1])
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, fmt.Sprintf("key %s %v: %s", s.AccessKeyID, win, sessionIDs(k)), fmt.Sprintf("arn %s %v: %s", s.SessionARN, win, sessionIDs(a)))
		}
	}
	return out
}

func sessionIDs(ss []timeline.Session) string {
	var b strings.Builder
	for _, s := range ss {
		fmt.Fprintf(&b, "%s/%s/%s ", s.EventID[34:], s.AccessKeyID, s.SessionName)
	}
	return b.String()
}

// A shared suffix never returns another key's or another name's session:
// each lookup returns exactly the sessions whose full value matches, in
// the store's order, as store.Memory does.
func TestSessionLookupsCompareFullValues(t *testing.T) {
	d := migrated(t, nil)
	m := store.NewMemory()
	ss := indexSessions()
	for _, st := range []store.Store{d, m} {
		if _, err := st.ReplaceEvents(ctx, []store.EventBatch{{Key: timeline.EventKey{Org: "o", Source: "aws", Tenant: "111111111111", EventID: "x"},
			SessionsOnly: true, Sessions: ss}}); err != nil {
			t.Fatal(err)
		}
	}
	got := lookups(t, d, ss)
	var want []string
	{
		w0, w1 := ss[2].IssuedAt, ss[8].IssuedAt
		for _, s := range ss {
			for _, win := range [][2]time.Time{{{}, storetest.FarFuture}, {w0, w1}} {
				k, _ := m.SessionsByKey(ctx, "o", s.AccessKeyID, win[0], win[1])
				a, _ := m.SessionsByARN(ctx, "o", s.SessionARN, win[0], win[1])
				want = append(want, fmt.Sprintf("key %s %v: %s", s.AccessKeyID, win, sessionIDs(k)), fmt.Sprintf("arn %s %v: %s", s.SessionARN, win, sessionIDs(a)))
			}
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("SQLite lookups differ from store.Memory:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !strings.Contains(strings.Join(got, "\n"), "ASIAEXAMPLE0SAMETAIL/") {
		t.Fatal("no lookup found anything; the comparison is vacuous")
	}
}

// The session lookups use the indexes made for them. SQLite would put a
// bound value into substr() (constant propagation) or prefer the time
// index, and then read every session of the org for each key.
func TestSessionLookupPlans(t *testing.T) {
	d := migrated(t, nil)
	plan := planOf(t, d)
	key := plan(sessionsByKey, "o", "ASIAEXAMPLE", 0, 1)
	if !strings.Contains(key, "SEARCH s USING INDEX sc_sessions_access_key (org=? AND <expr>=?)") {
		t.Errorf("SessionsByKey plan:\n%s", key)
	}
	arn := plan(sessionsByARN, "o", "t", "p", 0, 1)
	if !strings.Contains(arn, "SEARCH s USING INDEX sc_sessions_arn (org=? AND arn_prefix=? AND <expr>=? AND issued_at>? AND issued_at<?)") {
		t.Errorf("SessionsByARN plan:\n%s", arn)
	}
	up := plan(upsertSession, 1, 1, "e", 1, 2, "k", nil, 1, "", 1, "", 1, 1, "", 1)
	if strings.Contains(up, "SCAN") {
		t.Errorf("session upsert plan scans:\n%s", up)
	}
}

// A database written before 20261227060000 upgrades in place: every
// session keeps its rowid and reads back the same through the view and
// the lookups, writing the same sessions again changes nothing, and the
// indexes are the new ones.
func TestSessionIndexUpgrade(t *testing.T) {
	d, err := Open(ctx, filepath.Join(t.TempDir(), "sc.db"), Options{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	p, err := d.provider()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 20261227051500); err != nil {
		t.Fatal(err)
	}
	ss := indexSessions()
	key := timeline.EventKey{Org: "o", Source: "aws", Tenant: "111111111111", EventID: "x"}
	// The sessions are written as a binary of that schema wrote them:
	// without the ingest sequence, which came later (20261231000000).
	legacy := strings.Replace(strings.Replace(strings.Replace(upsertSession, ", ingest_seq)", ")", 1), ", ?)", ")", 1),
		", ingest_seq = excluded.ingest_seq", "", 1)
	var added map[string]int64
	if err := d.write(ctx, "legacy sessions", func(tx *sql.Tx) error {
		st := newStmts(ctx, tx)
		defer st.close()
		for i := range ss {
			args, err := d.sessionArgs(st, key.Org, &ss[i])
			if err != nil {
				return err
			}
			if _, err := st.exec(legacy, args...); err != nil {
				return err
			}
		}
		added = st.added
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	d.mergeStrings(added)
	const cols = `SELECT sid, org_id, source_tenant, source_event_id, issued_at, kind, access_key_id, expires, role_arn,
session_name, session_arn, caller, provider FROM sc_sts_sessions ORDER BY sid`
	before := dump(t, d, cols)
	beforeLookups := lookups(t, d, ss)
	genBefore, _ := d.Generation(ctx, "o")
	res, err := d.Migrate(ctx)
	if err != nil || len(res.Applied) != 6 || res.Applied[0].File != "20261227060000_index_keys.sql" {
		t.Fatalf("migrate: %+v %v", res, err)
	}
	if after := dump(t, d, cols); !reflect.DeepEqual(before, after) {
		t.Fatalf("view after upgrade differs:\nbefore %v\nafter  %v", before, after)
	}
	if got := lookups(t, d, ss); !reflect.DeepEqual(got, beforeLookups) {
		t.Errorf("lookups after upgrade differ:\n%s\nbefore\n%s", strings.Join(got, "\n"), strings.Join(beforeLookups, "\n"))
	}
	// The same sessions again: the unique key still finds them, so nothing
	// is inserted and the generation does not move.
	if _, err := d.ReplaceEvents(ctx, []store.EventBatch{{Key: key, SessionsOnly: true, Sessions: ss}}); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM sc_sessions`).Scan(&n); err != nil || n != len(ss) {
		t.Errorf("%d sessions after writing them again, want %d (%v)", n, len(ss), err)
	}
	if g, _ := d.Generation(ctx, "o"); g != genBefore {
		t.Errorf("writing the upgraded sessions again changed them (generation %d, was %d)", g, genBefore)
	}
	got := dump(t, d, `SELECT name, sql, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL FROM sqlite_schema
WHERE tbl_name = 'sc_sessions' AND type = 'index' ORDER BY name`)
	var idx []string
	for _, r := range got {
		s, _ := r[1].(string)
		idx = append(idx, fmt.Sprint(r[0], ": ", s))
	}
	want := []string{
		"sc_sessions_access_key: CREATE INDEX sc_sessions_access_key ON sc_sessions (org, substr(access_key_id, -8))",
		"sc_sessions_arn: CREATE INDEX sc_sessions_arn ON sc_sessions (org, arn_prefix, substr(arn_tail, -8), issued_at) WHERE arn_tail <> ''",
		"sc_sessions_roles: CREATE INDEX sc_sessions_roles ON sc_sessions (org, role, provider) WHERE kind = 3",
		"sc_sessions_seq: CREATE INDEX sc_sessions_seq ON sc_sessions (org, ingest_seq) WHERE ingest_seq > 0",
		"sc_sessions_time: CREATE INDEX sc_sessions_time ON sc_sessions (org, issued_at)",
		"sqlite_autoindex_sc_sessions_1: ",
	}
	if !reflect.DeepEqual(idx, want) {
		t.Errorf("indexes after upgrade:\n%s", strings.Join(idx, "\n"))
	}
	var cols3 []string
	rows, err := d.db.QueryContext(ctx, `SELECT name FROM pragma_index_info('sqlite_autoindex_sc_sessions_1') ORDER BY seqno`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		cols3 = append(cols3, c)
	}
	if strings.Join(cols3, ",") != "org,tenant,issued_at,event_id" {
		t.Errorf("unique key %v, want org, tenant, issued_at, event_id", cols3)
	}
}

// RawRecords reads by event id off the primary key, which leads with it
// after 20261227060000, in the key's order: no scan, no sort.
func TestRawRecordsPlan(t *testing.T) {
	d := migrated(t, nil)
	rows, err := d.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+rawRecordsByEvent, "o", "e")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var plan []string
	for rows.Next() {
		var id, parent, unused int
		var detail string
		if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		plan = append(plan, detail)
	}
	if strings.Join(plan, "\n") != "SEARCH sc_raw_records USING INDEX sqlite_autoindex_sc_raw_records_1 (org_id=? AND source_event_id=?)" {
		t.Errorf("RawRecords plan:\n%s", strings.Join(plan, "\n"))
	}
}

// Raw records written before 20261227060000 keep every column, and their
// rowids, through the upgrade, and read back by event id as before.
func TestRawRecordsUpgrade(t *testing.T) {
	d, err := Open(ctx, filepath.Join(t.TempDir(), "sc.db"), Options{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	p, err := d.provider()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 20261227051500); err != nil {
		t.Fatal(err)
	}
	for i, r := range []struct {
		tenant, event, ref string
		z                  []byte
	}{
		{"222222222222", "e1", "s3://example-bucket/a.json.gz#1", store.CompressRaw([]byte(`{"z":1}`))},
		{"111111111111", "e1", "", nil},
		{"111111111111", "e2", "s3://example-bucket/b.json.gz#7", store.CompressRaw([]byte(`{"z":2}`))},
	} {
		if _, err := d.db.ExecContext(ctx, `INSERT INTO sc_raw_records (org_id, source, source_tenant, source_event_id, occurred_at,
raw_ref, record, bytes, truncated, record_z, summary, unredacted) VALUES ('o', 'aws.cloudtrail', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			r.tenant, r.event, 1_000+i, r.ref, fmt.Sprintf(`{"n":%d}`, i), 10+i, i%2, r.z, (i+1)%2, i/2); err != nil {
			t.Fatal(err)
		}
	}
	const cols = `SELECT rowid, org_id, source, source_tenant, source_event_id, occurred_at, raw_ref, record, bytes, truncated,
record_z, summary, unredacted FROM sc_raw_records ORDER BY rowid`
	before := dump(t, d, cols)
	readBefore, err := d.RawRecords(ctx, "o", "e1")
	if err != nil || len(readBefore) != 2 {
		t.Fatalf("%d raw records before, %v", len(readBefore), err)
	}
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if after := dump(t, d, cols); !reflect.DeepEqual(before, after) {
		t.Fatalf("raw records after upgrade differ:\nbefore %v\nafter  %v", before, after)
	}
	readAfter, err := d.RawRecords(ctx, "o", "e1")
	if err != nil || !reflect.DeepEqual(readAfter, readBefore) {
		t.Errorf("RawRecords after upgrade: %+v %v\nbefore %+v", readAfter, err, readBefore)
	}
	var idx int
	if err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_schema WHERE name = 'sc_raw_records_event'`).Scan(&idx); err != nil || idx != 0 {
		t.Errorf("the event index is still there (%d, %v)", idx, err)
	}
}

// With staging on, sessions wait in sc_sessions_staged, unseen by the
// lookups and without a generation bump, until MergeSessions moves them;
// then the store holds what writing them directly holds: the last of two
// versions wins, a session stored alike is no change, and each org's
// generation moves only when its sessions changed. Sessions staged by a
// handle that was closed before merging are merged by the next one.
func TestSessionStagingAndMerge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sc.db")
	tel := &Telemetry{}
	d, err := Open(ctx, path, Options{Create: true, Tel: tel})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	direct := migrated(t, nil)
	ss := indexSessions()
	changed := ss[1]
	changed.SessionName, changed.SessionARN = "renamed", "arn:aws:sts::111111111111:assumed-role/app/renamed"
	write := func(st store.Store, org string, s ...timeline.Session) {
		t.Helper()
		if _, err := st.ReplaceEvents(ctx, []store.EventBatch{{Key: timeline.EventKey{Org: org, Source: "aws", Tenant: "111111111111", EventID: "x"},
			SessionsOnly: true, Sessions: s}}); err != nil {
			t.Fatal(err)
		}
	}
	// Stored before staging starts, on both.
	write(d, "o", ss[:4]...)
	write(direct, "o", ss[:4]...)
	g0, _ := d.Generation(ctx, "o")
	d.SetSessionStaging(true)
	write(d, "o", ss[4:]...)
	write(d, "o", changed)
	write(d, "o", ss[2]) // stored alike: no change
	write(d, "p", ss[0])
	if got, _ := d.SessionsByKey(ctx, "o", ss[8].AccessKeyID, time.Time{}, storetest.FarFuture); len(got) != 1 {
		t.Errorf("staged sessions were read before the merge: %s", sessionIDs(got))
	}
	// Staging changes nothing a reader sees and moves no generation.
	gStaged, _ := d.Generation(ctx, "o")
	if gStaged != g0 {
		t.Errorf("staging moved the generation from %d to %d", g0, gStaged)
	}
	d.Close() // a run killed before it merged
	d, err = Open(ctx, path, Options{Tel: tel})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	if err := d.MergeSessions(ctx); err != nil {
		t.Fatal(err)
	}
	write(direct, "o", ss[4:]...)
	write(direct, "o", changed)
	write(direct, "o", ss[2])
	write(direct, "p", ss[0])
	if got, want := lookups(t, d, append(ss, changed)), lookups(t, direct, append(ss, changed)); !reflect.DeepEqual(got, want) {
		t.Errorf("merged sessions differ from sessions written directly:\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	all := `SELECT org_id, source_tenant, source_event_id, issued_at, kind, access_key_id, expires, role_arn,
session_name, session_arn, caller, provider, subject FROM sc_sts_sessions ORDER BY org_id, issued_at, source_event_id`
	if got, want := dump(t, d, all), dump(t, direct, all); !reflect.DeepEqual(got, want) {
		t.Errorf("merged rows differ:\n%v\nwant\n%v", got, want)
	}
	if g, _ := d.Generation(ctx, "o"); g != gStaged+1 {
		t.Errorf("generation of o %d after the merge, want %d", g, gStaged+1)
	}
	if g, _ := d.Generation(ctx, "p"); g != 1 {
		t.Errorf("generation of p %d after the merge, want 1", g)
	}
	var left int
	if err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM sc_sessions_staged`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d sessions left staged (%v)", left, err)
	}
	// Nothing staged: no write, no bump. The same sessions staged again:
	// merged as no change, no bump.
	if err := d.MergeSessions(ctx); err != nil {
		t.Fatal(err)
	}
	d.SetSessionStaging(true)
	write(d, "o", ss[4:]...)
	gAgain, _ := d.Generation(ctx, "o")
	if err := d.MergeSessions(ctx); err != nil {
		t.Fatal(err)
	}
	if g, _ := d.Generation(ctx, "o"); g != gAgain {
		t.Errorf("merging sessions stored alike moved the generation from %d to %d", gAgain, g)
	}
	snap := tel.Snapshot()
	if snap["sqlite_session_merges"] != uint64(2) || snap["sqlite_sessions_merged"] != uint64(len(ss)-4+3+len(ss)-4) ||
		snap["sqlite_sessions_changed"] != uint64(len(ss)-4+1+1) {
		t.Errorf("telemetry %v", snap)
	}
}

// A merge that fails leaves every staged session staged, and the store as
// it was, for the next merge.
func TestSessionMergeFailureKeepsStaged(t *testing.T) {
	d := migrated(t, nil)
	d.SetSessionStaging(true)
	ss := indexSessions()
	if _, err := d.ReplaceEvents(ctx, []store.EventBatch{{Key: timeline.EventKey{Org: "o", Source: "aws", Tenant: "111111111111", EventID: "x"},
		SessionsOnly: true, Sessions: ss}}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.db.ExecContext(ctx, `CREATE TRIGGER no_sessions BEFORE INSERT ON sc_sessions BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
		t.Fatal(err)
	}
	if err := d.MergeSessions(ctx); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("merge err %v, want the insert's", err)
	}
	var staged, stored int
	if err := d.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sc_sessions_staged), (SELECT count(*) FROM sc_sessions)`).Scan(&staged, &stored); err != nil {
		t.Fatal(err)
	}
	if staged != len(ss) || stored != 0 {
		t.Errorf("after a failed merge %d staged, %d stored; want %d and 0", staged, stored, len(ss))
	}
	if g, _ := d.Generation(ctx, "o"); g != 0 {
		t.Errorf("a staging write and a failed merge moved the generation to %d", g)
	}
	if _, err := d.db.ExecContext(ctx, `DROP TRIGGER no_sessions`); err != nil {
		t.Fatal(err)
	}
	if err := d.MergeSessions(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := d.SessionsByKey(ctx, "o", ss[0].AccessKeyID, time.Time{}, storetest.FarFuture); len(got) == 0 {
		t.Error("the retried merge stored nothing")
	}
	if _, err := d.db.ExecContext(ctx, `DROP TABLE sc_sessions_staged`); err != nil {
		t.Fatal(err)
	}
	if err := d.MergeSessions(ctx); err == nil {
		t.Error("a merge without its staging table succeeded")
	}
	if _, err := d.Prune(ctx, time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC), true, 0); err == nil {
		t.Error("a prune whose merge failed succeeded")
	}
}

// db prune merges staged sessions before it deletes, so a staged session
// older than the retention cut is pruned and counted with the stored ones,
// not brought back by the next merge; a newer staged one is merged and kept.
func TestPruneMergesStagedSessions(t *testing.T) {
	d := migrated(t, nil)
	ss := indexSessions() // issued 2026-10-01
	write := func(s ...timeline.Session) {
		t.Helper()
		if _, err := d.ReplaceEvents(ctx, []store.EventBatch{{Key: timeline.EventKey{Org: "o", Source: "aws", Tenant: "111111111111", EventID: "x"},
			SessionsOnly: true, Sessions: s}}); err != nil {
			t.Fatal(err)
		}
	}
	write(ss[0])
	d.SetSessionStaging(true)
	write(ss[1])
	late := ss[2]
	late.IssuedAt, late.Expires = late.IssuedAt.AddDate(0, 3, 0), late.Expires.AddDate(0, 3, 0)
	write(late)
	d.SetSessionStaging(false)
	// The window starts 2027-01-01: sessions before 2026-12-01 go.
	start := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	res, err := d.Prune(ctx, start, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	if res.Sessions != 2 {
		t.Errorf("pruned %d sessions, want 2 (one stored, one staged)", res.Sessions)
	}
	if err := d.MergeSessions(ctx); err != nil {
		t.Fatal(err)
	}
	for _, s := range []timeline.Session{ss[0], ss[1]} {
		if got, _ := d.SessionsByKey(ctx, "o", s.AccessKeyID, time.Time{}, storetest.FarFuture); len(got) != 0 {
			t.Errorf("session %s came back after the prune: %s", s.EventID, sessionIDs(got))
		}
	}
	if got, _ := d.SessionsByKey(ctx, "o", late.AccessKeyID, time.Time{}, storetest.FarFuture); len(got) != 1 {
		t.Errorf("the newer staged session was not kept: %s", sessionIDs(got))
	}
}

// planOf returns EXPLAIN QUERY PLAN's details for a query on d.
func planOf(t *testing.T, d *DB) func(q string, args ...any) string {
	t.Helper()
	return func(q string, args ...any) string {
		rows, err := d.db.QueryContext(ctx, "EXPLAIN QUERY PLAN "+q, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rows.Close() }()
		var b strings.Builder
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			b.WriteString(detail + "\n")
		}
		return b.String()
	}
}

// Session cleanup follows chained callers by access key and session ARN
// on the indexes keyed on their last 8 characters (ADR-0021): the chained
// reference scan and both candidate lookups search sc_sessions_access_key
// and sc_sessions_arn, never every old session.
func TestPruneLookupPlans(t *testing.T) {
	d := migrated(t, nil)
	plan := planOf(t, d)
	old := strings.ReplaceAll(oldSession, "?cutoff", "100")
	refs := plan(chainedRefs(old), 1)
	for _, want := range []string{"USING INDEX sc_sessions_access_key (org=? AND <expr>=?)", "USING INDEX sc_sessions_arn (org=? AND arn_prefix=? AND <expr>=?"} {
		if !strings.Contains(refs, want) {
			t.Errorf("chained references plan lacks %q:\n%s", want, refs)
		}
	}
	byKey := plan("SELECT sid FROM "+candidatesByKey(old), 1, `["ASIAEXAMPLE"]`)
	if !strings.Contains(byKey, "USING INDEX sc_sessions_access_key (org=? AND <expr>=?)") {
		t.Errorf("candidates by key plan:\n%s", byKey)
	}
	byARN := plan(candidatesByARN("SELECT sid FROM ", old), `[["p","t"]]`, 1)
	if !strings.Contains(byARN, "USING INDEX sc_sessions_arn (org=? AND arn_prefix=? AND <expr>=?") {
		t.Errorf("candidates by ARN plan:\n%s", byARN)
	}
}

// Session cleanup and staged sessions (ADR-0021). The prune merges what is
// staged before it reads, so a staged chained session keeps its parent;
// and a session staged, or a merge, by another process while the prune
// reads moves the generation, so the prune stops before deleting.
func TestPruneSessionsAndStaging(t *testing.T) {
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	setup := func(t *testing.T) (*DB, *DB, []string) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "sc.db")
		d, err := Open(ctx, path, Options{Create: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(d.Close)
		if _, err := d.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		var keys []string
		for i := range 6 {
			s := storetest.Session(fmt.Sprintf("old-%d", i), fmt.Sprintf("ASIAOLD%05d", i), 0)
			s.IssuedAt, s.Expires = t0.Add(time.Duration(i)*time.Minute), t0.Add(time.Hour)
			if err := d.PutSession(ctx, "o", s); err != nil {
				t.Fatal(err)
			}
			keys = append(keys, s.AccessKeyID)
		}
		recent := storetest.Session("recent", "ASIARECENT0001", 0)
		recent.IssuedAt = t0.Add(72 * time.Hour)
		if err := d.PutSession(ctx, "o", recent); err != nil {
			t.Fatal(err)
		}
		other, err := Open(ctx, path, Options{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(other.Close)
		other.SetSessionStaging(true)
		return d, other, keys
	}
	chained := func(parent string) timeline.Session {
		s := storetest.Session("chained", "ASIACHAINED0001", 0)
		s.IssuedAt = t0.Add(72 * time.Hour)
		s.Caller = timeline.Actor{Type: "AssumedRole", AccessKeyID: parent}
		return s
	}
	left := func(t *testing.T, d *DB, keys []string) int {
		t.Helper()
		n := 0
		for _, k := range keys {
			got, err := d.SessionsByKey(ctx, "o", k, time.Time{}, storetest.FarFuture)
			if err != nil {
				t.Fatal(err)
			}
			n += len(got)
		}
		return n
	}
	t.Run("merges before it reads", func(t *testing.T) {
		d, other, keys := setup(t)
		if err := other.PutSession(ctx, "o", chained(keys[2])); err != nil {
			t.Fatal(err)
		}
		st, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if st.Interrupted || st.Pruned != 5 {
			t.Errorf("stats %+v, want 5 pruned", st)
		}
		if got, _ := d.SessionsByKey(ctx, "o", keys[2], time.Time{}, storetest.FarFuture); len(got) != 1 {
			t.Error("the parent of a staged chained session was pruned")
		}
	})
	t.Run("a session staged right after its merge", func(t *testing.T) {
		// Between the prune's merge and its reads: the reads miss the
		// session, so the staging mark, read before the merge, must stop
		// the deletes.
		d, other, keys := setup(t)
		testHookAfterMerge = func() {
			if err := other.PutSession(ctx, "o", chained(keys[2])); err != nil {
				t.Fatal(err)
			}
		}
		defer func() { testHookAfterMerge = nil }()
		st, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !st.Interrupted || st.Pruned != 0 {
			t.Errorf("stats %+v, want interrupted before any delete", st)
		}
		if got, _ := d.SessionsByKey(ctx, "o", keys[2], time.Time{}, storetest.FarFuture); len(got) != 1 {
			t.Error("the parent of a session staged after the merge was pruned")
		}
	})
	hook, batch := PruneTestHooks()
	defer func(h func(int), b int) { *hook, *batch = h, b }(*hook, *batch)
	*batch = 2
	for name, write := range map[string]func(t *testing.T, other *DB, keys []string){
		"a session staged while it reads": func(t *testing.T, other *DB, keys []string) {
			if err := other.PutSession(ctx, "o", chained(keys[2])); err != nil {
				t.Fatal(err)
			}
		},
		"a merge while it reads": func(t *testing.T, other *DB, keys []string) {
			// Staged as if before the prune read (the staging mark set
			// back), then merged by another process: only the merge's
			// generation move can stop the prune.
			var mark int64
			if err := other.db.QueryRowContext(ctx, stagedMark).Scan(&mark); err != nil {
				t.Fatal(err)
			}
			tx, err := other.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			st := newStmts(ctx, tx)
			args, err := other.sessionArgs(st, "o", ptr(chained(keys[2])))
			if err == nil {
				_, err = st.exec(stageSession, args...)
			}
			st.close()
			if err != nil {
				_ = tx.Rollback()
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE sqlite_sequence SET seq = ? WHERE name = 'sc_sessions_staged'`, mark); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := other.MergeSessions(ctx); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			d, other, keys := setup(t)
			done := false
			*hook = func(int) {
				if !done {
					done = true
					write(t, other, keys)
				}
			}
			defer func() { *hook = nil }()
			st, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if !st.Interrupted || st.Pruned != 0 {
				t.Errorf("stats %+v, want interrupted before any delete", st)
			}
			if n := left(t, d, keys); n != len(keys) {
				t.Errorf("%d of %d old sessions left", n, len(keys))
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }
