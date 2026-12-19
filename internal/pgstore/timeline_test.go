package pgstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// The shared store suite, the same one store.Memory passes, run as the
// runtime role (DML and EXECUTE on sc_ensure_month only).
func TestStoreConformance(t *testing.T) {
	if testCluster == nil {
		t.Skip("set " + TestDatabaseURLEnv + " to run the Postgres integration tests")
	}
	storetest.Run(t, func(t *testing.T) store.Store {
		d, _ := migrated(t)
		return d
	}, storetest.Options{})
}

func rowAt(id, subject string, at time.Time) timeline.Row {
	r := storetest.Row("111111111111", id, subject, 0)
	r.OccurredAt = at
	return r
}

func partitions(t *testing.T, d *DB, parent string) int {
	t.Helper()
	var n int
	if err := d.pool.QueryRow(context.Background(), `SELECT count(*) FROM pg_inherits WHERE inhparent = $1::regclass`, parent).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The runtime role has no DDL, yet ingest writes rows and sessions of any
// month, years back included: sc_ensure_month creates the partitions with
// the migrate role's rights. Nothing lands in the DEFAULT partitions.
func TestRuntimeRoleWritesAcrossMonths(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	months := []time.Time{
		time.Date(2023, 3, 31, 23, 59, 59, 0, time.UTC), // more than two years back
		time.Date(2024, 11, 1, 0, 0, 0, 0, time.UTC),    // first second of a month
		time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC),
	}
	var batch []store.EventBatch
	for i, at := range months {
		r := rowAt(fmt.Sprintf("e%d", i), "arn:aws:s3:::example-bucket", at)
		s := storetest.Session(fmt.Sprintf("e%d", i), "ASIAEXAMPLE", 0)
		s.IssuedAt = at
		batch = append(batch, store.EventBatch{Key: r.EventKey(), Rows: []timeline.Row{r}, Sessions: []timeline.Session{s}})
	}
	// A session of a month no row has.
	old := storetest.Session("s-2022", "ASIAEXAMPLEOLD", 0)
	old.IssuedAt = time.Date(2022, 12, 31, 23, 0, 0, 0, time.UTC)
	batch = append(batch, store.EventBatch{Key: timeline.EventKey{Org: "o", Tenant: old.Tenant, EventID: old.EventID}, SessionsOnly: true, Sessions: []timeline.Session{old}})
	if _, err := d.ReplaceEvents(ctx, batch); err != nil {
		t.Fatal(err)
	}
	// DEFAULT plus one per month: 4 months for both tables.
	if n := partitions(t, d, "sc_timeline_rows"); n != 5 {
		t.Errorf("sc_timeline_rows has %d partitions, want 5", n)
	}
	if n := partitions(t, d, "sc_sts_sessions"); n != 5 {
		t.Errorf("sc_sts_sessions has %d partitions, want 5", n)
	}
	if n, err := d.DefaultPartitionRows(ctx); err != nil || n != 0 {
		t.Errorf("default partitions hold %d (%v), want 0", n, err)
	}
	if rows, _ := d.EntityRows(ctx, "o", "arn:aws:s3:::example-bucket"); len(rows) != 3 {
		t.Errorf("rows %d", len(rows))
	}
	recent, _ := d.SessionsByKey(ctx, "o", "ASIAEXAMPLE", time.Time{}, storetest.FarFuture)
	prior, _ := d.SessionsByKey(ctx, "o", "ASIAEXAMPLEOLD", time.Time{}, storetest.FarFuture)
	if len(recent) != 3 || recent[0].EventID != "e0" || len(prior) != 1 || prior[0].EventID != "s-2022" {
		t.Errorf("sessions %+v %+v", recent, prior)
	}
	snap := d.tel.Snapshot()
	if snap["partitions_ensured"] != uint64(4) || snap["default_partition_rows"] != uint64(0) || snap["generation_bumps"] != uint64(1) {
		t.Errorf("telemetry %v", snap)
	}
	// A second batch in known months calls sc_ensure_month no more.
	r := rowAt("again", "arn:aws:s3:::example-bucket", months[0].Add(-time.Hour))
	if _, err := d.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}); err != nil {
		t.Fatal(err)
	}
	if d.tel.Snapshot()["partitions_ensured"] != uint64(4) {
		t.Errorf("known month ensured again: %v", d.tel.Snapshot())
	}
}

// A row that bypasses sc_ensure_month lands in DEFAULT and is counted.
func TestDefaultPartitionRowsCounted(t *testing.T) {
	d, db := migrated(t)
	ctx := context.Background()
	m := open(t, db.migrateURL, nil)
	if _, err := m.pool.Exec(ctx, `INSERT INTO sc_timeline_rows (org_id, source, source_tenant, source_event_id, subject, occurred_at, observed_at, actor, facts_hash)
VALUES ('o', 's', '111111111111', 'e', 'x', '2031-01-01T00:00:00Z', now(), '{}', '\x00')`); err != nil {
		t.Fatal(err)
	}
	if n, err := d.DefaultPartitionRows(ctx); err != nil || n != 1 {
		t.Errorf("default partition rows %d %v, want 1", n, err)
	}
	// sc_ensure_month cannot create a month whose rows sit in DEFAULT: the
	// row must be moved by hand first, so the count is the signal.
	if _, err := d.pool.Exec(ctx, `SELECT sc_ensure_month('2031-01-01')`); err == nil {
		t.Error("partition created over rows in DEFAULT")
	}
}

func TestEnsureMonthRejectsBadInput(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	for _, arg := range []string{"'2026-10-02'", "NULL"} {
		_, err := d.pool.Exec(ctx, `SELECT sc_ensure_month(`+arg+`)`)
		if code := sqlState(err); code != "22023" {
			t.Errorf("sc_ensure_month(%s): %v (SQLSTATE %q), want invalid_parameter_value", arg, err, code)
		}
	}
	// Idempotent.
	for range 2 {
		if _, err := d.pool.Exec(ctx, `SELECT sc_ensure_month('2026-10-01')`); err != nil {
			t.Fatal(err)
		}
	}
}

// Two transactions (two organisations' batches) open the same new month at
// once: the month lock serialises them and both succeed.
func TestEnsureMonthConcurrent(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	tx1, err := d.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx1.Rollback(ctx) }()
	if _, err := tx1.Exec(ctx, `SELECT sc_ensure_month('2031-03-01')`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		tx2, err := d.pool.Begin(ctx)
		if err != nil {
			done <- err
			return
		}
		defer func() { _ = tx2.Rollback(ctx) }()
		if _, err := tx2.Exec(ctx, `SELECT sc_ensure_month('2031-03-01')`); err != nil {
			done <- err
			return
		}
		done <- tx2.Commit(ctx)
	}()
	select {
	case err := <-done:
		t.Fatalf("second transaction did not wait for the first: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx1.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("second transaction: %v", err)
	}
	if n := partitions(t, d, "sc_timeline_rows"); n != 2 {
		t.Errorf("%d partitions, want DEFAULT and 2031-03", n)
	}
}

// Two organisations' writers reach the same new months at once, through
// ReplaceEvents: both batches commit.
func TestTwoOrgsSameNewMonths(t *testing.T) {
	d, db := migrated(t)
	other := open(t, db.runtimeURL, nil) // a second process: its own month cache
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for w, st := range []*DB{d, other} {
		wg.Go(func() {
			for _, batch := range storetest.Bulk(1500, "v1") {
				for i := range batch {
					org := fmt.Sprintf("org-%d", w)
					batch[i].Key.Org = org
					batch[i].Rows[0].OrgID = org
				}
				if _, err := st.ReplaceEvents(ctx, batch); err != nil {
					errs[w] = err
					return
				}
			}
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
	for _, org := range []string{"org-0", "org-1"} {
		subs, _ := d.Subjects(ctx, org)
		n := 0
		for _, s := range subs {
			rows, _ := d.EntityRows(ctx, org, s)
			n += len(rows)
		}
		if n != 1500 {
			t.Errorf("%s: %d rows", org, n)
		}
	}
}

// A failure the database finds mid-batch (here a NUL byte, which Postgres
// text cannot hold) rolls the whole batch back, generation included, and
// the error names the event.
func TestBatchRollsBackOnDatabaseError(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	good := storetest.Row("111111111111", "good", "a", 1)
	bad := storetest.Row("111111111111", "bad", "b", 2)
	bad.Action = "up\x00date"
	_, err := d.ReplaceEvents(ctx, []store.EventBatch{
		{Key: good.EventKey(), Rows: []timeline.Row{good}, Sessions: []timeline.Session{storetest.Session("good", "ASIAEXAMPLE", 1)}},
		{Key: bad.EventKey(), Rows: []timeline.Row{bad}},
	})
	var ee *store.EventError
	if !errors.As(err, &ee) || ee.EventID != "bad" {
		t.Fatalf("error %v, want one naming event bad", err)
	}
	if subs, _ := d.Subjects(ctx, "o"); len(subs) != 0 {
		t.Errorf("rows of a failed batch are visible: %v", subs)
	}
	if s, _ := d.SessionsByKey(ctx, "o", "ASIAEXAMPLE", time.Time{}, storetest.FarFuture); len(s) != 0 {
		t.Errorf("sessions of a failed batch are visible: %d", len(s))
	}
	if g, _ := d.Generation(ctx, "o"); g != 0 {
		t.Errorf("generation %d after a failed batch", g)
	}
	// The months of the failed batch were rolled back too, so a later
	// batch must create them again.
	if _, err := d.ReplaceEvent(ctx, good.EventKey(), "", []timeline.Row{good}); err != nil {
		t.Fatal(err)
	}
	if n, _ := d.DefaultPartitionRows(ctx); n != 0 {
		t.Errorf("%d rows in DEFAULT", n)
	}
}

func TestGenerationFollowsWrites(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	r := storetest.Row("111111111111", "e1", "a", 1)
	if _, err := d.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	iv := timeline.Interval{Stream: timeline.Stream{Source: src, Tenant: acct}, From: t0, To: t0, Status: timeline.CoverageBackfilled}
	for range 2 {
		if err := d.AddCoverage(ctx, "o", iv); err != nil {
			t.Fatal(err)
		}
	}
	if g, _ := d.Generation(ctx, "o"); g != 2 {
		t.Errorf("generation %d, want 2 (one batch, one new interval)", g)
	}
	if _, err := d.BumpGeneration(ctx, "p"); err != nil {
		t.Fatal(err)
	}
	if g, err := d.TotalGeneration(ctx); err != nil || g != 3 {
		t.Errorf("total generation %d %v", g, err)
	}
	if err := d.AddCoverage(ctx, "", iv); err == nil {
		t.Error("empty org accepted")
	}
	if _, err := d.ReplaceEvents(ctx, []store.EventBatch{{Key: timeline.EventKey{EventID: "x"}}}); err == nil {
		t.Error("empty org accepted in a batch")
	}
}

func TestSessionsByKeyAndRoles(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	at := func(day, sec int) time.Time { return time.Date(2026, 10, day, 0, 0, sec, 0, time.UTC) }
	mk := func(id, tenant, key string, issued time.Time, kind, role, provider string) timeline.Session {
		s := storetest.Session(id, key, 0)
		s.Tenant, s.IssuedAt, s.Kind, s.RoleARN, s.Provider = tenant, issued, kind, role, provider
		return s
	}
	const roleA, roleB = "arn:aws:iam::111111111111:role/a", "arn:aws:iam::111111111111:role/B"
	sessions := []timeline.Session{
		mk("e2", "111111111111", "ASIAEXAMPLEK", at(5, 0), timeline.SessionAssumeRole, roleA, ""),
		mk("E1", "111111111111", "ASIAEXAMPLEK", at(5, 0), timeline.SessionAssumeRole, roleB, ""), // tie on time: "E1" < "e2" bytewise
		mk("e2", "000000000000", "ASIAEXAMPLEK", at(5, 0), timeline.SessionAssumeRole, roleA, ""), // tie on time and id
		mk("e0", "111111111111", "ASIAEXAMPLEK", time.Date(2025, 9, 30, 23, 0, 0, 0, time.UTC), timeline.SessionSAML, roleA, "arn:aws:iam::111111111111:saml-provider/z"),
		mk("e9", "111111111111", "ASIAEXAMPLEK", at(20, 0), timeline.SessionSAML, roleA, "arn:aws:iam::111111111111:saml-provider/Y"),
		mk("x1", "111111111111", "ASIAEXAMPLEOTHER", at(5, 0), timeline.SessionAssumeRole, roleA, ""),
		mk("x2", "111111111111", "ASIAEXAMPLEX", at(5, 0), timeline.SessionSAML, "", "p"),
	}
	var batch []store.EventBatch
	for _, s := range sessions {
		batch = append(batch, store.EventBatch{Key: timeline.EventKey{Org: "o", Tenant: s.Tenant, EventID: s.EventID}, SessionsOnly: true, Sessions: []timeline.Session{s}})
	}
	if _, err := d.ReplaceEvents(ctx, batch); err != nil {
		t.Fatal(err)
	}
	ids := func(ss []timeline.Session) string {
		var out []string
		for _, s := range ss {
			out = append(out, s.EventID+"@"+s.Tenant[:1])
		}
		return strings.Join(out, " ")
	}
	cases := []struct {
		from, to time.Time
		want     string
	}{
		{at(5, 0), at(5, 0), "E1@1 e2@0 e2@1"},               // both ends inclusive, ties in byte order
		{at(5, 1), at(20, 0), "e9@1"},                        // lower bound excludes, upper includes
		{time.Time{}, at(5, 0), "e0@1 E1@1 e2@0 e2@1"},       // no lower bound, across months
		{time.Time{}, at(31, 0), "e0@1 E1@1 e2@0 e2@1 e9@1"}, // everything
		{at(21, 0), at(31, 0), ""},
	}
	for _, c := range cases {
		got, err := d.SessionsByKey(ctx, "o", "ASIAEXAMPLEK", c.from, c.to)
		if err != nil {
			t.Fatal(err)
		}
		if ids(got) != c.want {
			t.Errorf("[%v, %v]: %q, want %q", c.from, c.to, ids(got), c.want)
		}
	}
	if got, _ := d.SessionsByKey(ctx, "other", "ASIAEXAMPLEK", time.Time{}, at(31, 0)); len(got) != 0 {
		t.Errorf("another org sees %d sessions", len(got))
	}
	roles, err := d.SessionRoles(ctx, "o", timeline.SessionSAML)
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(roles) != "[{"+roleA+" arn:aws:iam::111111111111:saml-provider/Y} {"+roleA+" arn:aws:iam::111111111111:saml-provider/z}]" {
		t.Errorf("saml roles %v", roles)
	}
	roles, _ = d.SessionRoles(ctx, "o", timeline.SessionAssumeRole)
	if fmt.Sprint(roles) != "[{"+roleB+" } {"+roleA+" }]" {
		t.Errorf("assume-role roles %v", roles)
	}
}

func TestRetryable(t *testing.T) {
	for code, want := range map[string]bool{"40001": true, "40P01": true, "23505": false} {
		if got := retryable(fmt.Errorf("x: %w", &pgconn.PgError{Code: code})); got != want {
			t.Errorf("%s: %v", code, got)
		}
	}
	if retryable(errors.New("other")) {
		t.Error("a plain error is retryable")
	}
}

// Once the pool is closed every timeline call fails, and no error shows
// the password.
func TestTimelineErrorsAfterClose(t *testing.T) {
	d, db := migrated(t)
	d.Close()
	ctx := context.Background()
	r := storetest.Row("111111111111", "e1", "a", 1)
	_, e1 := d.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r})
	_, e2 := d.EntityRows(ctx, "o", "a")
	_, e3 := d.Subjects(ctx, "o")
	e4 := d.AddCoverage(ctx, "o", timeline.Interval{})
	_, e5 := d.Coverage(ctx, "o")
	e6 := d.PutSession(ctx, "o", storetest.Session("e1", "ASIAEXAMPLE", 1))
	_, e8 := d.SessionsByKey(ctx, "o", "k", time.Time{}, time.Now())
	_, e9 := d.SessionsByKey(ctx, "o", "k", time.Now(), time.Now())
	_, e10 := d.SessionRoles(ctx, "o", "k")
	_, e11 := d.TotalGeneration(ctx)
	_, e12 := d.DefaultPartitionRows(ctx)
	for i, err := range []error{e1, e2, e3, e4, e5, e6, e8, e9, e10, e11, e12} {
		if err == nil {
			t.Errorf("call %d succeeded on a closed pool", i+1)
			continue
		}
		if strings.Contains(err.Error(), testCluster.runtimePW) || strings.Contains(err.Error(), db.runtimeURL) {
			t.Errorf("call %d leaks the URL: %v", i+1, err)
		}
	}
	if err := d.PutSession(ctx, "o", timeline.Session{}); err == nil {
		t.Error("a session without a key was accepted")
	}
	if _, err := d.ReplaceEvent(ctx, r.EventKey(), "", []timeline.Row{r, r}); !errors.Is(err, store.ErrBadRows) {
		t.Errorf("duplicate subject: %v", err)
	}
}

// BenchmarkReplaceEvents writes 500-event batches with telemetry on and off
// (AGENTS.md: prove the overhead).
func BenchmarkReplaceEvents(b *testing.B) {
	if testCluster == nil {
		b.Skip("set " + TestDatabaseURLEnv)
	}
	for _, on := range []bool{false, true} {
		name := "telemetry=off"
		var tel *Telemetry
		if on {
			name, tel = "telemetry=on", &Telemetry{}
		}
		b.Run(name, func(b *testing.B) {
			d := benchDB(b, tel)
			ctx := context.Background()
			pass := 0
			for b.Loop() {
				pass++
				for _, batch := range storetest.Bulk(500, fmt.Sprintf("aws.cloudtrail/v%d+x", pass)) {
					if _, err := d.ReplaceEvents(ctx, batch); err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}

// The generation moves only when a batch changed the org's data: a
// re-delivery of the same rows and sessions bumps nothing, so serve keeps
// its cached pages; a changed session or row bumps once.
func TestGenerationOnlyOnChange(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	r := rowAt("e1", "arn:aws:s3:::example-bucket", time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC))
	s := storetest.Session("s1", "ASIAEXAMPLE", 0)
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
	bumps := d.tel.GenerationBumps.Load()
	for range 3 {
		if _, err := d.ReplaceEvents(ctx, batch); err != nil {
			t.Fatal(err)
		}
	}
	if g := gen(); g != 1 || d.tel.GenerationBumps.Load() != bumps {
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
