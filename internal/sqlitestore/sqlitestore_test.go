package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

var ctx = context.Background()

// migrated opens a fresh, migrated database file in the test's directory.
func migrated(t testing.TB, tel *Telemetry) *DB {
	t.Helper()
	d, err := Open(ctx, filepath.Join(t.TempDir(), "sc.db"), Options{Tel: tel, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return d
}

// The shared store suite, the one store.Memory and Postgres pass, with no
// option trimmed: the concurrency tests included.
func TestStoreConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store { return migrated(t, &Telemetry{}) }, storetest.Options{})
}

func TestSharedCursorsAccountsGeneration(t *testing.T) {
	storetest.RunCursors(t, func(t *testing.T) storetest.CursorStore { return migrated(t, nil) })
	storetest.RunAccounts(t, func(t *testing.T) store.Accounts { return migrated(t, nil) })
	storetest.RunGeneration(t, func(t *testing.T) storetest.GenerationStore { return migrated(t, nil) })
}

func TestParseURL(t *testing.T) {
	for raw, want := range map[string]string{
		"sqlite:///var/lib/sc/simplechange.db": "/var/lib/sc/simplechange.db",
		"sqlite:data/sc.db":                    "data/sc.db",
		"sqlite:./sc.db":                       "sc.db",
		"SQLite:///tmp/a%20b.db":               "/tmp/a b.db",
	} {
		got, err := ParseURL(raw)
		if err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{"postgres://u@h/db", "host=h dbname=d", ""} {
		if _, err := ParseURL(raw); !errors.Is(err, ErrNotSQLite) {
			t.Errorf("%s: %v, want ErrNotSQLite", raw, err)
		}
	}
	for _, raw := range []string{"sqlite://host/x.db", "sqlite:///x.db?mode=ro", "sqlite:", "sqlite:///dir/", "sqlite:///a%zz", "sqlite:rel%3Fmode=ro.db", "sqlite:///a%23b.db"} {
		if _, err := ParseURL(raw); err == nil || errors.Is(err, ErrNotSQLite) {
			t.Errorf("%s: %v, want a parse error", raw, err)
		}
	}
}

func TestMigrateFreshThenNoop(t *testing.T) {
	tel := &Telemetry{}
	path := filepath.Join(t.TempDir(), "sub", "sc.db")
	if _, err := Open(ctx, path, Options{}); !errors.Is(err, ErrNoFile) {
		t.Fatalf("missing file without Create: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, os.ErrNotExist) {
		t.Error("a failed open created the directory")
	}
	if _, err := Open(ctx, t.TempDir(), Options{Create: true}); err == nil {
		t.Error("a directory opened as a database")
	}
	d, err := Open(ctx, path, Options{Tel: tel, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.CheckSchema(ctx); !errors.Is(err, ErrSchemaBehind) {
		t.Fatalf("fresh file: %v, want ErrSchemaBehind", err)
	}
	res, err := d.Migrate(ctx)
	if err != nil || len(res.Applied) != 12 || res.Version != 20261231000300 || res.Applied[0].File != "20261226000000_initial.sql" ||
		res.Applied[2].File != "20261227010000_unredacted.sql" {
		t.Fatalf("migrate: %+v %v", res, err)
	}
	if v, err := d.CheckSchema(ctx); err != nil || v != res.Version {
		t.Fatalf("check: %d %v", v, err)
	}
	again, err := d.Migrate(ctx)
	if err != nil || len(again.Applied) != 0 || again.Version != res.Version {
		t.Fatalf("second migrate: %+v %v", again, err)
	}
	var av, jm string
	if err := d.db.QueryRowContext(ctx, `PRAGMA auto_vacuum`).Scan(&av); err != nil || av != "2" {
		t.Errorf("auto_vacuum %q %v, want 2 (incremental)", av, err)
	}
	if err := d.db.QueryRowContext(ctx, `PRAGMA journal_mode`).Scan(&jm); err != nil || jm != "wal" {
		t.Errorf("journal_mode %q %v", jm, err)
	}
	d.Close()
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v %v, want 0600", fi.Mode(), err)
	}
	snap := tel.Snapshot()
	if snap["migrations_applied"] != uint64(12) || snap["schema_version"] != int64(20261231000300) || snap["sqlite_db_bytes"].(uint64) == 0 {
		t.Errorf("telemetry %v", snap)
	}
}

// Every table and every index leads with org_id. sc_sessions leads with
// org, the id of its org_id in sc_session_strings; sc_session_strings holds
// strings, no organisation's rows, and is read only by value or id from a
// query that has already chosen the organisation (ADR-0020).
func TestEveryTableAndIndexLeadsWithOrgID(t *testing.T) {
	d := migrated(t, nil)
	rows, err := d.db.QueryContext(ctx, `SELECT m.name, i.name, (SELECT name FROM pragma_index_info(i.name) WHERE seqno = 0)
FROM sqlite_schema m JOIN pragma_index_list(m.name) i WHERE m.type = 'table' AND m.name LIKE 'sc\_%' ESCAPE '\'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	n := 0
	for rows.Next() {
		var table, index, first string
		if err := rows.Scan(&table, &index, &first); err != nil {
			t.Fatal(err)
		}
		n++
		if table == "sc_session_strings" || table == "sc_sessions" && first == "org" {
			continue
		}
		if first != "org_id" {
			t.Errorf("%s.%s leads with %s", table, index, first)
		}
	}
	if n < 12 {
		t.Errorf("only %d indexes checked", n)
	}
}

func TestTimeEncoding(t *testing.T) {
	for _, tm := range []time.Time{{}, time.Date(2026, 10, 25, 1, 2, 3, 456789123, time.UTC), time.Date(1700, 1, 1, 0, 0, 0, 0, time.UTC)} {
		n, err := ts(tm)
		if err != nil || !fromTS(n).Equal(tm) {
			t.Errorf("%v: %d %v", tm, n, err)
		}
	}
	if _, err := ts(time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Error("year 9999 stored")
	}
	if bound(time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)) != math.MaxInt64 || bound(time.Date(1, 1, 2, 0, 0, 0, 0, time.UTC)) != math.MinInt64+1 {
		t.Error("bounds not clamped")
	}
	// A row outside the range is refused, not stored wrong.
	d := migrated(t, nil)
	r := storetest.Row("111111111111", "e1", "a", 0)
	r.OccurredAt = time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := d.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r}); err == nil {
		t.Error("row in 2300 stored")
	}
}

// Writers on two connections of one file, from two stores (as two
// processes would open it), all commit: BEGIN IMMEDIATE queues them on
// SQLite's lock instead of failing on a lock upgrade.
func TestTwoStoresOneFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sc.db")
	telA, telB := &Telemetry{}, &Telemetry{}
	a, err := Open(ctx, path, Options{Tel: telA, Create: true})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if _, err := a.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	b, err := Open(ctx, path, Options{Tel: telB})
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	var wg sync.WaitGroup
	errs := make(chan error, 200)
	for w, d := range []*DB{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 100 {
				r := storetest.Row("111111111111", "e", "s", 0)
				r.SourceEventID = string(rune('a'+w)) + "-" + time.Duration(i).String()
				r.Subject = r.SourceEventID
				if _, err := d.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r}); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	subs, err := a.Subjects(ctx, "o")
	if err != nil || len(subs) != 200 {
		t.Errorf("subjects %d %v", len(subs), err)
	}
	if g, _ := a.Generation(ctx, "o"); g != 200 {
		t.Errorf("generation %d, want 200", g)
	}
	if telA.WriteTxs.Load()+telB.WriteTxs.Load() < 200 {
		t.Errorf("write txs %d + %d", telA.WriteTxs.Load(), telB.WriteTxs.Load())
	}
}

// A writer that finds the lock held past the busy timeout retries, and
// each retry is counted; one that never gets it fails with SQLITE_BUSY.
func TestBusyRetries(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sc.db")
	holder, err := Open(ctx, path, Options{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if _, err := holder.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	tel := &Telemetry{}
	d, err := Open(ctx, path, Options{Tel: tel, BusyTimeout: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tx, err := holder.db.BeginTx(ctx, nil) // BEGIN IMMEDIATE: holds the write lock
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	go func() {
		<-release
		time.Sleep(60 * time.Millisecond)
		_ = tx.Rollback()
	}()
	close(release)
	if _, err := d.BumpGeneration(ctx, "o"); err != nil {
		t.Fatalf("bump after the lock was released: %v", err)
	}
	if tel.BusyRetries.Load() == 0 {
		t.Error("no busy retry counted")
	}
	// Held for good: every attempt fails.
	tx, err = holder.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := d.BumpGeneration(ctx, "o"); !busy(err) {
		t.Errorf("held lock: %v, want SQLITE_BUSY", err)
	}
}

func TestPrune(t *testing.T) {
	tel := &Telemetry{}
	d := migrated(t, tel)
	at := func(y int, m time.Month) time.Time { return time.Date(y, m, 10, 12, 0, 0, 0, time.UTC) }
	var batch []store.EventBatch
	for i, tm := range []time.Time{at(2026, 1), at(2026, 1), at(2026, 2), at(2026, 6)} {
		r := storetest.FullRow("e"+string(rune('0'+i)), "arn:aws:s3:::example-"+string(rune('a'+i)), tm)
		batch = append(batch, store.EventBatch{Key: r.EventKey(), Version: r.NormalizerVersion, Rows: []timeline.Row{r},
			Raw: &store.RawRecord{OccurredAt: tm, RawRef: "f#1", Record: []byte(`{"padding":"` + string(make([]byte, 0)) + `"}`), Bytes: 14}})
	}
	for i, tm := range []time.Time{at(2025, 12), at(2026, 1), at(2026, 5)} {
		s := storetest.Session("s"+string(rune('0'+i)), "ASIAEXAMPLE", 0)
		s.IssuedAt = tm
		batch = append(batch, store.EventBatch{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: s.Tenant, EventID: s.EventID},
			SessionsOnly: true, Sessions: []timeline.Session{s}})
	}
	if _, err := d.ReplaceEvents(ctx, batch); err != nil {
		t.Fatal(err)
	}
	iv := timeline.Interval{Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: "111111111111"}, From: at(2026, 1), To: at(2026, 6), Status: timeline.CoverageBackfilled}
	if err := d.AddCoverage(ctx, "o", iv); err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	plan, err := d.Prune(ctx, start, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Applied || plan.Rows != 3 || len(plan.RowMonths) != 2 || plan.RowMonths[0] != (store.MonthCount{Month: "2026-01", N: 2}) ||
		plan.Sessions != 2 || plan.RawRecords != 3 || plan.Coverage.Cut != 1 {
		t.Fatalf("plan %+v", plan)
	}
	g0, _ := d.Generation(ctx, "o")
	res, err := d.Prune(ctx, start, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Applied || res.Rows != plan.Rows || res.Sessions != plan.Sessions || res.Coverage != plan.Coverage {
		t.Errorf("applied %+v, planned %+v", res, plan)
	}
	if subs, _ := d.Subjects(ctx, "o"); len(subs) != 1 {
		t.Errorf("subjects left %v", subs)
	}
	if ss, _ := d.SessionsByKey(ctx, "o", "ASIAEXAMPLE", time.Time{}, storetest.FarFuture); len(ss) != 1 {
		t.Errorf("sessions left %d", len(ss))
	}
	if cov, _ := d.Coverage(ctx, "o"); len(cov) != 1 || !cov[0].From.Equal(start) {
		t.Errorf("coverage %+v", cov)
	}
	if g, _ := d.Generation(ctx, "o"); g != g0+1 {
		t.Errorf("generation %d, want %d", g, g0+1)
	}
	// Nothing left to prune: applied, nothing changed, no bump.
	if again, err := d.Prune(ctx, start, true, 0); err != nil || again.Rows+again.Sessions != 0 {
		t.Errorf("second prune %+v %v", again, err)
	}
	if g, _ := d.Generation(ctx, "o"); g != g0+1 {
		t.Errorf("an empty prune bumped the generation to %d", g)
	}
}

// db prune hands the freed pages back: the file shrinks.
func TestPruneShrinksFile(t *testing.T) {
	tel := &Telemetry{}
	d := migrated(t, tel)
	big := make([]byte, 4000)
	for i := range big {
		big[i] = 'x'
	}
	old := time.Date(2025, 1, 10, 0, 0, 0, 0, time.UTC)
	for b := range 10 {
		var batch []store.EventBatch
		for i := range 100 {
			r := storetest.FullRow("e"+time.Duration(b*100+i).String(), "arn:aws:s3:::example", old)
			batch = append(batch, store.EventBatch{Key: r.EventKey(), Version: r.NormalizerVersion, Rows: []timeline.Row{r},
				Raw: &store.RawRecord{OccurredAt: old, Record: []byte(`"` + string(big) + `"`), Bytes: len(big) + 2}})
		}
		if _, err := d.ReplaceEvents(ctx, batch); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	before := FileBytes(d.path)
	if _, err := d.Prune(ctx, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), true, 0); err != nil {
		t.Fatal(err)
	}
	after := FileBytes(d.path)
	if after*2 > before || tel.VacuumedPages.Load() == 0 {
		t.Errorf("file %d -> %d bytes, %d pages vacuumed", before, after, tel.VacuumedPages.Load())
	}
}

func TestCountersAndTotalGeneration(t *testing.T) {
	tel := &Telemetry{}
	d := migrated(t, tel)
	scope, _ := store.Scope("111111111111", "us-east-1", "management")
	for _, c := range []string{"a", "b"} {
		if err := d.SaveCursor(ctx, store.Cursor{OrgID: "o", Source: "aws.cloudtrail", Scope: scope, Cursor: c}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.UpsertAccount(ctx, storetest.Account("o", "111111111111")); err != nil {
		t.Fatal(err)
	}
	for _, o := range []string{"o", "o", "p"} {
		if _, err := d.BumpGeneration(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	if g, err := d.TotalGeneration(ctx); err != nil || g != 3 {
		t.Errorf("total generation %d %v", g, err)
	}
	snap := tel.Snapshot()
	if snap["cursor_saves"].(map[string]uint64)[scope] != 2 || snap["account_upserts"] != uint64(1) || snap["generation_bumps"] != uint64(3) ||
		snap["sqlite_write_txs"] != uint64(6) || snap["sqlite_busy_retries"] != uint64(0) {
		t.Errorf("telemetry %v", snap)
	}
	var nilTel *Telemetry
	nilTel.cursorSave("x", false)
	if nilTel.Snapshot() != nil {
		t.Error("nil telemetry snapshot")
	}
}

// Once the store is closed every call fails, reads and writes alike.
func TestErrorsAfterClose(t *testing.T) {
	d := migrated(t, nil)
	if d.Path() == "" || len(TelemetryFields()) == 0 {
		t.Error("path or telemetry fields missing")
	}
	d.Close()
	d.Close() // twice is harmless
	r := storetest.Row("111111111111", "e1", "a", 0)
	scope, _ := store.Scope("111111111111", "us-east-1", "management")
	cur := store.Cursor{OrgID: "o", Source: "aws.cloudtrail", Scope: scope, Cursor: "c"}
	iv := timeline.Interval{Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: "111111111111"}, From: time.Unix(0, 0), To: time.Unix(1, 0)}
	calls := map[string]func() error{
		"ReplaceEvent": func() error {
			_, err := d.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r})
			return err
		},
		"ReplaceEventsCursor": func() error {
			_, err := d.ReplaceEventsCursor(ctx, []store.EventBatch{{Key: r.EventKey(), Version: r.NormalizerVersion, Rows: []timeline.Row{r}}}, cur)
			return err
		},
		"PutSession":      func() error { return d.PutSession(ctx, "o", storetest.Session("s", "ASIAEXAMPLE", 0)) },
		"EntityRows":      func() error { _, err := d.EntityRows(ctx, "o", "a"); return err },
		"Subjects":        func() error { _, err := d.Subjects(ctx, "o"); return err },
		"DroppedWrites":   func() error { _, err := d.DroppedWrites(ctx, "o", 10); return err },
		"RawRecords":      func() error { _, err := d.RawRecords(ctx, "o", "e1"); return err },
		"SessionsByKey":   func() error { _, err := d.SessionsByKey(ctx, "o", "k", time.Time{}, storetest.FarFuture); return err },
		"SessionsByARN":   func() error { _, err := d.SessionsByARN(ctx, "o", "arn", time.Time{}, storetest.FarFuture); return err },
		"SessionRoles":    func() error { _, err := d.SessionRoles(ctx, "o", timeline.SessionAssumeRole); return err },
		"AddCoverage":     func() error { return d.AddCoverage(ctx, "o", iv) },
		"Coverage":        func() error { _, err := d.Coverage(ctx, "o"); return err },
		"GetCursor":       func() error { _, _, err := d.GetCursor(ctx, "o", "aws.cloudtrail", scope); return err },
		"SaveCursor":      func() error { return d.SaveCursor(ctx, cur) },
		"Cursors":         func() error { _, err := d.Cursors(ctx, "o", "aws.cloudtrail"); return err },
		"UpsertAccount":   func() error { _, err := d.UpsertAccount(ctx, storetest.Account("o", "111111111111")); return err },
		"Accounts":        func() error { _, err := d.Accounts(ctx, "o"); return err },
		"BumpGeneration":  func() error { _, err := d.BumpGeneration(ctx, "o"); return err },
		"Generation":      func() error { _, err := d.Generation(ctx, "o"); return err },
		"TotalGeneration": func() error { _, err := d.TotalGeneration(ctx); return err },
		"CheckSchema":     func() error { _, err := d.CheckSchema(ctx); return err },
		"Migrate":         func() error { _, err := d.Migrate(ctx); return err },
		"Prune":           func() error { _, err := d.Prune(ctx, time.Now(), false, 0); return err },
		"PruneApply":      func() error { _, err := d.Prune(ctx, time.Now(), true, 0); return err },
		"PruneSessions":   func() error { _, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{}); return err },
	}
	for name, call := range calls {
		if err := call(); err == nil {
			t.Errorf("%s after close succeeded", name)
		}
	}
	storetest.AttributionFailsAfterClose(t, d, "o")
}

// A statement that fails inside a batch rolls the whole batch back, and
// the error names the event; corrupt stored JSON is an error on read, not
// a silently empty field.
func TestFailuresInsideTransactions(t *testing.T) {
	d := migrated(t, nil)
	if _, err := d.db.ExecContext(ctx, `DROP TABLE sc_raw_records`); err != nil {
		t.Fatal(err)
	}
	r := storetest.Row("111111111111", "e1", "a", 0)
	batch := []store.EventBatch{{Key: r.EventKey(), Version: r.NormalizerVersion, Rows: []timeline.Row{r},
		Raw: &store.RawRecord{OccurredAt: r.OccurredAt, Record: []byte(`{}`), Bytes: 2}}}
	var ee *store.EventError
	if _, err := d.ReplaceEvents(ctx, batch); !errors.As(err, &ee) || ee.EventID != "e1" {
		t.Errorf("batch with a failing statement: %v", err)
	}
	if subs, _ := d.Subjects(ctx, "o"); len(subs) != 0 {
		t.Errorf("rows of a failed batch stored: %v", subs)
	}
	if g, _ := d.Generation(ctx, "o"); g != 0 {
		t.Errorf("a failed batch bumped the generation to %d", g)
	}
	for _, q := range []string{
		`INSERT INTO sc_timeline_rows (org_id, source, source_tenant, source_event_id, subject, occurred_at, observed_at, actor, facts_hash, ingest_seq) VALUES ('o', 's', 't', 'e', 'bad', 1, 1, 'not json', x'00', (SELECT top + 1 FROM sc_ingest_seq))`,
		`INSERT INTO sc_session_strings (value) VALUES ('o'), ('t')`,
		`INSERT INTO sc_sessions (org, tenant, event_id, issued_at, kind, access_key_id, role, arn_prefix, caller, provider, ingest_seq)
SELECT (SELECT id FROM sc_session_strings WHERE value = 'o'), (SELECT id FROM sc_session_strings WHERE value = 't'), 'e', 1, 1, 'k', 1, 1, 'not json', 1,
(SELECT top + 1 FROM sc_ingest_seq)`,
		`INSERT INTO sc_aws_accounts (org_id, account_id, role_arn, external_id, regions, connected_at) VALUES ('o', '111111111111', 'arn:aws:iam::111111111111:role/r', 'x', 'not json', 1)`,
	} {
		if _, err := d.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.EntityRows(ctx, "o", "bad"); err == nil {
		t.Error("corrupt actor read")
	}
	if _, err := d.SessionsByKey(ctx, "o", "k", time.Time{}, storetest.FarFuture); err == nil {
		t.Error("corrupt caller read")
	}
	if _, err := d.Accounts(ctx, "o"); err == nil {
		t.Error("corrupt regions read")
	}
	// No session expired a grace before the newest event (all are at 1ns),
	// so the prune returns before reading any row.
	if st, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{}); err != nil || st.Skipped != store.PruneSkippedNothingExpired {
		t.Errorf("session prune with nothing expired: %+v %v", st, err)
	}
	// A change three days later makes the corrupt session old, and a
	// change that uses its key makes the prune read it whole.
	if _, err := d.db.ExecContext(ctx, `INSERT INTO sc_timeline_rows (org_id, source, source_tenant, source_event_id, subject, occurred_at, observed_at, actor, facts_hash, ingest_seq)
VALUES ('o', 's', 't', 'e2', 'later', 259200000000000, 1, '{"access_key_id":"k"}', x'00', (SELECT top + 1 FROM sc_ingest_seq))`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{}); err == nil {
		t.Error("session prune over a corrupt actor succeeded")
	}
	if _, err := d.db.ExecContext(ctx, `DELETE FROM sc_timeline_rows WHERE subject = 'bad'`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{}); err == nil {
		t.Error("session prune over a corrupt caller succeeded")
	}
	var keep *keepError
	err := d.write(ctx, "x", func(*sql.Tx) error { return &keepError{errors.New("as is")} })
	if err == nil || err.Error() != "as is" || errors.As(err, &keep) {
		t.Errorf("keepError not unwrapped: %v", err)
	}
	if (&keepError{errors.New("m")}).Unwrap() == nil {
		t.Error("keepError has no cause")
	}
}

// db migrate (Create) takes group and other access away from a file that
// exists with a looser mode, and from its -wal file; a plain open leaves
// the mode alone.
func TestCreateTightensMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sc.db")
	d, err := Open(ctx, path, Options{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	d.Close()
	// An empty -wal file, as a crash can leave one; SQLite ignores it.
	if err := os.WriteFile(path+"-wal", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path+"-wal", 0o700); err != nil {
		t.Fatal(err)
	}
	d, err = Open(ctx, path, Options{})
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o644 {
		t.Errorf("a plain open changed the mode to %v", fi.Mode().Perm())
	}
	d, err = Open(ctx, path, Options{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("database mode %v after db migrate, want 0600", fi.Mode().Perm())
	}
	if fi, err := os.Stat(path + "-wal"); err == nil && fi.Mode().Perm() != 0o600 {
		t.Errorf("-wal mode %v after db migrate", fi.Mode().Perm())
	}
}

// Ingest tuning reaches every connection: a 256 MiB page cache and a 65,536
// page WAL auto-checkpoint, while an untuned open leaves SQLite's defaults.
func TestOpenConnectionTuning(t *testing.T) {
	if _, err := Open(ctx, filepath.Join(t.TempDir(), "bad.db"), Options{Create: true, CacheSizeKiB: -1}); err == nil {
		t.Error("a negative cache size was accepted")
	}
	path := filepath.Join(t.TempDir(), "tuned.db")
	d, err := Open(ctx, path, Options{Create: true, CacheSizeKiB: 262144, WalAutoCheckpointPages: 65536})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	// Hold two connections at once so the pragmas are checked on both.
	c1, err := d.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c1.Close() }()
	c2, err := d.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close() }()
	for i, c := range []*sql.Conn{c1, c2} {
		var cache, auto int
		if err := c.QueryRowContext(ctx, `PRAGMA cache_size`).Scan(&cache); err != nil {
			t.Fatal(err)
		}
		if err := c.QueryRowContext(ctx, `PRAGMA wal_autocheckpoint`).Scan(&auto); err != nil {
			t.Fatal(err)
		}
		if cache != -262144 || auto != 65536 {
			t.Errorf("connection %d: cache_size %d, wal_autocheckpoint %d; want -262144, 65536", i, cache, auto)
		}
	}
	plain, err := Open(ctx, filepath.Join(t.TempDir(), "plain.db"), Options{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	var cache, auto int
	if err := plain.db.QueryRowContext(ctx, `PRAGMA cache_size`).Scan(&cache); err != nil {
		t.Fatal(err)
	}
	if err := plain.db.QueryRowContext(ctx, `PRAGMA wal_autocheckpoint`).Scan(&auto); err != nil {
		t.Fatal(err)
	}
	if cache == -262144 || auto == 65536 {
		t.Errorf("untuned open has cache_size %d, wal_autocheckpoint %d", cache, auto)
	}
	// A reader handle keeps the checkpoint setting and takes its own,
	// smaller cache.
	r, err := d.Reader(ctx, 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.db.QueryRowContext(ctx, `PRAGMA cache_size`).Scan(&cache); err != nil {
		t.Fatal(err)
	}
	if err := r.db.QueryRowContext(ctx, `PRAGMA wal_autocheckpoint`).Scan(&auto); err != nil {
		t.Fatal(err)
	}
	if cache != -1024 || auto != 65536 || r.tel != nil {
		t.Errorf("reader: cache_size %d, wal_autocheckpoint %d, telemetry %v; want -1024, 65536, none", cache, auto, r.tel)
	}
}

// Checkpoint leaves the WAL empty without losing committed rows, so a bulk
// ingest does not leave a large -wal file beside the database.
func TestCheckpointTruncatesWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wal.db")
	d, err := Open(ctx, path, Options{Create: true, CacheSizeKiB: 262144, WalAutoCheckpointPages: 65536})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := d.db.ExecContext(ctx, `CREATE TABLE wal_test (x BLOB)`); err != nil {
		t.Fatal(err)
	}
	blob := make([]byte, 4096)
	for range 200 {
		if _, err := d.db.ExecContext(ctx, `INSERT INTO wal_test VALUES (?)`, blob); err != nil {
			t.Fatal(err)
		}
	}
	before, err := os.Stat(path + "-wal")
	if err != nil || before.Size() == 0 {
		t.Fatalf("WAL before checkpoint: %v %v", before, err)
	}
	if err := d.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path + "-wal"); err == nil && fi.Size() != 0 {
		t.Errorf("WAL is %d bytes after checkpoint, want 0", fi.Size())
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
	var n int
	if err := d.db.QueryRowContext(ctx, `SELECT count(*) FROM wal_test`).Scan(&n); err != nil || n != 200 {
		t.Errorf("rows after checkpoint: %d, %v", n, err)
	}
}

// The stored attribution answers suite (ADR-0022), which Postgres runs too.
func TestSharedAnswers(t *testing.T) {
	storetest.RunAnswers(t, func(t *testing.T) storetest.AnswerStore { return migrated(t, nil) })
}

// A binary older than the ingest sequence writes rows and sessions without
// it: the triggers refuse both, an insert and a content update alike.
func TestOlderWriterRefused(t *testing.T) {
	d := migrated(t, nil)
	r := storetest.Row("111111111111", "e1", "a", 0)
	if _, err := d.ReplaceEvent(ctx, r.EventKey(), r.NormalizerVersion, []timeline.Row{r}); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO sc_timeline_rows (org_id, source, source_tenant, source_event_id, subject, occurred_at, observed_at, actor, facts_hash) VALUES ('o', 's', 't', 'e', 'x', 1, 1, '{}', x'00')`,
		`UPDATE sc_timeline_rows SET action = 'delete' WHERE org_id = 'o'`,
		`INSERT INTO sc_sessions (org, tenant, event_id, issued_at, kind, access_key_id, role, arn_prefix, caller, provider) VALUES (1, 1, 'e', 1, 1, 'k', 1, 1, 'x', 1)`,
	} {
		_, err := d.db.ExecContext(ctx, q)
		if err == nil || !strings.Contains(err.Error(), "needs a newer simple-change") {
			t.Errorf("%s: %v, want the upgrade error", q, err)
		}
	}
}

// A file a newer binary migrated can be read but not written.
func TestSchemaAheadRefusesWrites(t *testing.T) {
	d := migrated(t, nil)
	if _, err := d.CheckWritable(ctx); err != nil {
		t.Fatalf("current schema: %v", err)
	}
	if _, err := d.db.ExecContext(ctx, `INSERT INTO `+MigrationsTable+` (version_id, is_applied) VALUES (29990101000000, 1)`); err != nil {
		t.Fatal(err)
	}
	if v, err := d.CheckSchema(ctx); err != nil || v != 29990101000000 {
		t.Errorf("read check: %d %v", v, err)
	}
	if _, err := d.CheckWritable(ctx); !errors.Is(err, ErrSchemaAhead) {
		t.Errorf("write check: %v, want ErrSchemaAhead", err)
	}
}
