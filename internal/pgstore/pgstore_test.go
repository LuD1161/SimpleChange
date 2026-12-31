package pgstore

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
)

const (
	acct  = "111111111111"
	acct2 = "222222222222"
	org   = "org-a"
	orgB  = "org-b"
	src   = "aws.cloudtrail"

	// the first migration, named with goose's timestamp prefix
	firstFile    = "20261219200000_accounts_cursors_generation.sql"
	firstVersion = int64(20261219200000)
	// the timeline migration, the dropped-writes migration, and the schema
	// version after every migration
	timelineFile   = "20261219210000_timeline_sessions_coverage.sql"
	droppedFile    = "20261224000000_dropped_writes.sql"
	sessionsFile   = "20261224010000_sessions_by_arn.sql"
	rawFile        = "20261225000000_raw_records.sql"
	summaryFile    = "20261227000000_raw_summary.sql"
	unredFile      = "20261227010000_unredacted.sql"
	rolesFile      = "20261227020000_session_roles_index.sql"
	stringsFile    = "20261227030000_session_strings.sql"
	pruneFile      = "20261227051500_session_prune_state.sql"
	keptOldFile    = "20261230010000_session_prune_kept_old.sql"
	answersFile    = "20261231000000_attribution_answers.sql"
	reopenFile     = "20261231000100_attr_reopens.sql"
	manualFile     = "20261231000200_attr_manual.sql"
	eventOrderFile = "20261231000300_timeline_rows_event_order.sql"
	latestVersion  = int64(20261231000300)
)

func account(o, id string, regions ...string) Account {
	return Account{OrgID: o, AccountID: id, RoleARN: "arn:aws:iam::" + id + ":role/simple-change-read", ExternalID: "ext-00000000-0000-4000-8000-000000000001", Regions: regions}
}

func sqlState(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func TestMigrateFreshThenNoop(t *testing.T) {
	db := freshDB(t)
	tel := &Telemetry{}
	m := open(t, db.migrateURL, tel)
	ctx := context.Background()

	res, err := m.Migrate(ctx, testCluster.runtime)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Applied) != 15 || res.Applied[0].Version != firstVersion || res.Applied[0].File != firstFile ||
		res.Applied[1].File != timelineFile || res.Applied[2].File != droppedFile || res.Applied[3].File != sessionsFile ||
		res.Applied[4].File != rawFile || res.Applied[5].File != summaryFile || res.Applied[6].File != unredFile || res.Applied[7].File != rolesFile ||
		res.Applied[8].File != stringsFile || res.Applied[9].File != pruneFile || res.Applied[10].File != keptOldFile ||
		res.Applied[11].File != answersFile || res.Applied[12].File != reopenFile || res.Applied[13].File != manualFile ||
		res.Applied[14].File != eventOrderFile || res.Version != latestVersion {
		t.Fatalf("first run: %+v", res)
	}
	wantGrants := []string{"sc_attr_answers", "sc_attr_link_values", "sc_attr_links", "sc_attr_manual", "sc_attr_meta", "sc_attr_reopens", "sc_aws_accounts", "sc_coverage", "sc_dropped_writes", "sc_ingest_cursors", "sc_org_generation", "sc_raw_records", "sc_session_prune", "sc_session_strings", "sc_sessions", "sc_sts_sessions", "sc_timeline_rows", MigrationsTable}
	if !slices.Equal(res.Granted, wantGrants) {
		t.Errorf("granted %v, want %v", res.Granted, wantGrants)
	}

	again, err := m.Migrate(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Applied) != 0 || again.Version != latestVersion || again.Granted != nil {
		t.Errorf("re-run is not a no-op: %+v", again)
	}
	if v, err := m.CheckSchema(ctx); err != nil || v != latestVersion {
		t.Errorf("check schema: %d %v", v, err)
	}
	snap := tel.Snapshot()
	// 15 tables and the sc_sts_sessions view, the migrations table, EXECUTE
	// on sc_ensure_month, SELECT on the two DEFAULT partitions and the
	// four sequences.
	if snap["migrations_applied"] != uint64(15) || snap["schema_version"] != latestVersion || snap["runtime_grants"] != uint64(25) {
		t.Errorf("telemetry %v", snap)
	}
}

func TestConcurrentMigrateAppliesOnce(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	results := make([]MigrateResult, 3)
	errs := make([]error, 3)
	for i := range results {
		wg.Go(func() {
			d := open(t, db.migrateURL, nil)
			results[i], errs[i] = d.Migrate(ctx, "")
		})
	}
	wg.Wait()
	total := 0
	for i := range results {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		total += len(results[i].Applied)
	}
	if total != 14 {
		t.Errorf("%d migrations applied, want each of the 14 once", total)
	}
}

func TestCheckSchemaBehind(t *testing.T) {
	db := freshDB(t)
	d := open(t, db.migrateURL, nil)
	if _, err := d.CheckSchema(context.Background()); !errors.Is(err, ErrSchemaBehind) {
		t.Errorf("fresh database: %v, want ErrSchemaBehind", err)
	}
	// A recorded version older than the binary's is behind too.
	ctx := context.Background()
	if _, err := d.pool.Exec(ctx, `CREATE TABLE schema_migrations (id serial PRIMARY KEY, version_id bigint NOT NULL, is_applied boolean NOT NULL, tstamp timestamp DEFAULT now());
INSERT INTO schema_migrations (version_id, is_applied) VALUES (0, true)`); err != nil {
		t.Fatal(err)
	}
	if v, err := d.CheckSchema(ctx); !errors.Is(err, ErrSchemaBehind) || v != 0 {
		t.Errorf("version 0: %d %v, want ErrSchemaBehind", v, err)
	}
}

// Every table leads with org_id, and so does every key and index on it.
func TestEveryTableAndKeyLeadsWithOrgID(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	rows, err := d.pool.Query(ctx, `
SELECT c.relname, a.attname
  FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = 1
 WHERE c.relkind IN ('r', 'p') AND c.relname LIKE 'sc\_%' AND c.relnamespace = current_schema()::regnamespace`)
	if err != nil {
		t.Fatal(err)
	}
	tables := 0
	for rows.Next() {
		var rel, col string
		if err := rows.Scan(&rel, &col); err != nil {
			t.Fatal(err)
		}
		tables++
		if col != "org_id" {
			t.Errorf("%s starts with %s, want org_id", rel, col)
		}
	}
	rows.Close()
	// 16 tables plus the two DEFAULT partitions (monthly partitions are
	// created by ingest, not by migrate).
	if tables != 18 {
		t.Errorf("%d sc_ tables, want 18", tables)
	}
	idx, err := d.pool.Query(ctx, `
SELECT i.indexrelid::regclass::text, a.attname
  FROM pg_index i JOIN pg_class c ON c.oid = i.indrelid
  JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = i.indkey[0]
 WHERE c.relname LIKE 'sc\_%'`)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for idx.Next() {
		var name, col string
		if err := idx.Scan(&name, &col); err != nil {
			t.Fatal(err)
		}
		n++
		if col != "org_id" {
			t.Errorf("index %s starts with %s, want org_id", name, col)
		}
	}
	idx.Close()
	if n < 3 {
		t.Errorf("%d indexes, want a key on every table", n)
	}
}

// The runtime role reads and writes the sc_* tables but cannot change the
// schema or the migration record.
func TestRuntimeRoleHasNoDDL(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	if _, err := d.UpsertAccount(ctx, account(org, acct, "us-east-1")); err != nil {
		t.Fatalf("runtime write: %v", err)
	}
	if got, err := d.Accounts(ctx, org); err != nil || len(got) != 1 {
		t.Fatalf("runtime read: %v %v", got, err)
	}
	if _, err := d.pool.Exec(ctx, `DELETE FROM sc_aws_accounts WHERE org_id = $1`, org); err != nil {
		t.Fatalf("runtime delete: %v", err)
	}
	if v, err := d.CheckSchema(ctx); err != nil || v != latestVersion {
		t.Errorf("runtime check schema: %d %v", v, err)
	}
	for _, stmt := range []string{
		`CREATE TABLE sc_extra (org_id text)`,
		`ALTER TABLE sc_aws_accounts ADD COLUMN note text`,
		`DROP TABLE sc_ingest_cursors`,
		`CREATE INDEX ON sc_aws_accounts (role_arn)`,
		`TRUNCATE sc_org_generation`,
		`INSERT INTO schema_migrations (version_id, is_applied) VALUES (99, true)`,
		`ALTER TABLE sc_timeline_rows ADD COLUMN note text`,
		`CREATE TABLE sc_timeline_rows_2099_01 PARTITION OF sc_timeline_rows FOR VALUES FROM ('2099-01-01') TO ('2099-02-01')`,
		`DROP TABLE sc_timeline_rows_default`,
		`TRUNCATE sc_timeline_rows`,
		`ALTER TABLE sc_sessions DETACH PARTITION sc_sessions_default`,
		`DROP TABLE sc_sessions`,
		`CREATE INDEX ON sc_sessions (session_name)`,
		`DROP VIEW sc_sts_sessions`,
		`CREATE OR REPLACE VIEW sc_sts_sessions AS SELECT 1`,
		`ALTER TABLE sc_session_strings ADD COLUMN note text`,
		`UPDATE sc_session_strings SET value = 'x'`,
		`DELETE FROM sc_session_strings`,
		`TRUNCATE sc_session_strings`,
		`ALTER TABLE sc_coverage DROP COLUMN reason`,
		`TRUNCATE sc_coverage`,
		`INSERT INTO sc_timeline_rows_default (org_id, source, source_tenant, source_event_id, subject, occurred_at, observed_at, actor, facts_hash) VALUES ('o', 's', 't', 'e', 'x', now(), now(), '{}', '\x00')`,
		`CREATE OR REPLACE FUNCTION sc_ensure_month(month date) RETURNS void LANGUAGE sql AS 'SELECT 1'`,
		`DELETE FROM schema_migrations`,
	} {
		_, err := d.pool.Exec(ctx, stmt)
		if code := sqlState(err); code != "42501" { // insufficient_privilege
			t.Errorf("%s: %v (SQLSTATE %q), want permission denied", stmt, err, code)
		}
	}
	// The runtime role cannot migrate either: start-up never gains DDL.
	fresh := freshDB(t)
	r := open(t, fresh.runtimeURL, nil)
	if _, err := r.Migrate(ctx, ""); err == nil {
		t.Error("runtime role migrated a fresh database")
	}
}

// The shared cursor, account and generation suites (storetest), run as
// the runtime role; the checks below them are Postgres-only: the unique
// key holds for any writer, and the counters are recorded.
func TestSharedCursorsAccountsGeneration(t *testing.T) {
	storetest.RunCursors(t, func(t *testing.T) storetest.CursorStore { d, _ := migrated(t); return d })
	storetest.RunAccounts(t, func(t *testing.T) store.Accounts { d, _ := migrated(t); return d })
	storetest.RunGeneration(t, func(t *testing.T) storetest.GenerationStore { d, _ := migrated(t); return d })
}

// The shared stored-answers suites (storetest.RunAnswers, RunReopens and
// RunManualActors, ADR-0022), run as the runtime role against Postgres.
func TestSharedAnswers(t *testing.T) {
	storetest.RunAnswers(t, func(t *testing.T) storetest.AnswerStore { d, _ := migrated(t); return d })
	storetest.RunReopens(t, func(t *testing.T) storetest.ReopenStore { d, _ := migrated(t); return d })
	storetest.RunManualActors(t, func(t *testing.T) storetest.ManualStore { d, _ := migrated(t); return d })
}

func TestAccountsUniqueAndCounted(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	a := account(org, acct, "us-east-1")
	if _, err := d.UpsertAccount(ctx, a); err != nil {
		t.Fatal(err)
	}
	// unique (org_id, account_id) holds for any writer, not only the upsert.
	_, err := d.pool.Exec(ctx, `INSERT INTO sc_aws_accounts (org_id, account_id, role_arn, external_id, connected_at) VALUES ($1, $2, $3, 'x', now())`, org, acct, a.RoleARN)
	if sqlState(err) != "23505" { // unique_violation
		t.Errorf("duplicate (org_id, account_id): %v, want a unique violation", err)
	}
	if d.tel.Snapshot()["account_upserts"] != uint64(1) {
		t.Errorf("telemetry %v", d.tel.Snapshot())
	}
}

func TestCursorsAndGenerationCounted(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	scope, _ := Scope(acct, "us-east-1", "management")
	scope2, _ := Scope(acct, "eu-west-1", "data")
	for _, c := range []Cursor{{OrgID: org, Source: src, Scope: scope, Cursor: "a"}, {OrgID: org, Source: src, Scope: scope, Cursor: "b"},
		{OrgID: org, Source: src, Scope: scope2, Cursor: "c"}} {
		if err := d.SaveCursor(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	for range 3 {
		if _, err := d.BumpGeneration(ctx, org); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.BumpGeneration(ctx, orgB); err != nil {
		t.Fatal(err)
	}
	snap := d.tel.Snapshot()
	saves := snap["cursor_saves"].(map[string]uint64)
	if saves[scope] != 2 || saves[scope2] != 1 || snap["cursor_save_errors"] != uint64(0) || snap["generation_bumps"] != uint64(4) {
		t.Errorf("telemetry %v", snap)
	}
	if g, err := d.TotalGeneration(ctx); err != nil || g != 4 {
		t.Errorf("total generation %d %v", g, err)
	}
}

// Once the pool is closed every call fails, and no error shows the
// password.
func TestErrorsAfterClose(t *testing.T) {
	d, db := migrated(t)
	d.Close()
	ctx := context.Background()
	scope, _ := Scope(acct, "us-east-1", "management")
	_, e1 := d.UpsertAccount(ctx, account(org, acct))
	_, e2 := d.Accounts(ctx, org)
	_, _, e3 := d.GetCursor(ctx, org, src, scope)
	e4 := d.SaveCursor(ctx, Cursor{OrgID: org, Source: src, Scope: scope})
	_, e5 := d.Cursors(ctx, org, src)
	_, e6 := d.BumpGeneration(ctx, org)
	_, e7 := d.Generation(ctx, org)
	_, e8 := d.Migrate(ctx, "")
	_, e9 := d.CheckSchema(ctx)
	for i, err := range []error{e1, e2, e3, e4, e5, e6, e7, e8, e9} {
		if err == nil {
			t.Errorf("call %d succeeded on a closed pool", i+1)
			continue
		}
		if strings.Contains(err.Error(), testCluster.runtimePW) || strings.Contains(err.Error(), db.runtimeURL) {
			t.Errorf("call %d leaks the URL: %v", i+1, err)
		}
	}
	if d.tel.Snapshot()["cursor_save_errors"] != uint64(1) {
		t.Errorf("cursor save failure not counted: %v", d.tel.Snapshot())
	}
	storetest.AttributionFailsAfterClose(t, d, org)
}

// A runtime role grant to a role that does not exist fails cleanly.
func TestGrantUnknownRole(t *testing.T) {
	db := freshDB(t)
	m := open(t, db.migrateURL, nil)
	if _, err := m.Migrate(context.Background(), "sc_test_no_such_role"); err == nil || !strings.Contains(err.Error(), "grant") {
		t.Errorf("grant to a missing role: %v", err)
	}
}

func TestOpenWrongPassword(t *testing.T) {
	db := freshDB(t)
	bad := strings.Replace(db.runtimeURL, testCluster.runtimePW, "wrong-secret-value", 1)
	_, err := Open(context.Background(), bad, Options{})
	if err == nil {
		t.Fatal("wrong password connected")
	}
	if strings.Contains(err.Error(), "wrong-secret-value") {
		t.Errorf("error shows the password: %v", err)
	}
}

// BenchmarkSaveCursor compares a cursor save with telemetry on and off
// (AGENTS.md: prove the overhead). A save is one round trip to Postgres, so
// the counters should vanish in its noise.
func BenchmarkSaveCursor(b *testing.B) {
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
			scope, _ := Scope(acct, "us-east-1", "management")
			c := Cursor{OrgID: org, Source: src, Scope: scope}
			for b.Loop() {
				c.Cursor = "page"
				if err := d.SaveCursor(ctx, c); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Cursor saves and generation bumps run inside a caller's transaction: a
// rollback leaves nothing, a commit makes both visible, and the counters
// are recorded on the transaction path as on the pool path.
func TestCursorAndGenerationInTx(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	scope, _ := Scope(acct, "us-east-1", "management")
	c := Cursor{OrgID: org, Source: src, Scope: scope, Cursor: "page-2"}

	tx, err := d.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SaveCursorTx(ctx, tx, c); err != nil {
		t.Fatal(err)
	}
	if g, err := d.BumpGenerationTx(ctx, tx, org); err != nil || g != 1 {
		t.Fatalf("bump in tx: %d %v", g, err)
	}
	// The transaction sees its own writes; the pool does not yet.
	if got, ok, err := d.GetCursorTx(ctx, tx, org, src, scope); err != nil || !ok || got.Cursor != "page-2" {
		t.Fatalf("read in tx: %+v %v %v", got, ok, err)
	}
	if list, err := d.CursorsTx(ctx, tx, org, src); err != nil || len(list) != 1 {
		t.Fatalf("list in tx: %+v %v", list, err)
	}
	if g, err := d.GenerationTx(ctx, tx, org); err != nil || g != 1 {
		t.Fatalf("generation in tx: %d %v", g, err)
	}
	if _, ok, _ := d.GetCursor(ctx, org, src, scope); ok {
		t.Error("uncommitted cursor visible outside the transaction")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := d.GetCursor(ctx, org, src, scope); err != nil || ok {
		t.Errorf("cursor after rollback: %v %v", ok, err)
	}
	if g, err := d.Generation(ctx, org); err != nil || g != 0 {
		t.Errorf("generation after rollback: %d %v", g, err)
	}

	tx, err = d.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c.Cursor = "page-3"
	if err := d.SaveCursorTx(ctx, tx, c); err != nil {
		t.Fatal(err)
	}
	if g, err := d.BumpGenerationTx(ctx, tx, org); err != nil || g != 1 {
		t.Fatalf("bump after rollback: %d %v, want 1", g, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if got, ok, err := d.GetCursor(ctx, org, src, scope); err != nil || !ok || got.Cursor != "page-3" {
		t.Errorf("cursor after commit: %+v %v %v", got, ok, err)
	}
	if g, err := d.Generation(ctx, org); err != nil || g != 1 {
		t.Errorf("generation after commit: %d %v", g, err)
	}

	// A failed statement aborts the transaction; the failure is counted.
	tx, err = d.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT 1/0`); err == nil {
		t.Fatal("division by zero succeeded")
	}
	if err := d.SaveCursorTx(ctx, tx, c); err == nil {
		t.Error("save in an aborted transaction succeeded")
	}
	if _, err := d.BumpGenerationTx(ctx, tx, org); err == nil {
		t.Error("bump in an aborted transaction succeeded")
	}
	if _, _, err := d.GetCursorTx(ctx, tx, org, src, scope); err == nil {
		t.Error("read in an aborted transaction succeeded")
	}
	if _, err := d.CursorsTx(ctx, tx, org, src); err == nil {
		t.Error("list in an aborted transaction succeeded")
	}
	if _, err := d.GenerationTx(ctx, tx, org); err == nil {
		t.Error("generation read in an aborted transaction succeeded")
	}
	_ = tx.Rollback(ctx)

	// Counters count successful statements, committed or not.
	snap := d.tel.Snapshot()
	if snap["cursor_saves"].(map[string]uint64)[scope] != 2 || snap["generation_bumps"] != uint64(2) || snap["cursor_save_errors"] != uint64(1) {
		t.Errorf("telemetry on the transaction path: %v", snap)
	}

	d.Close()
	if _, err := d.Begin(ctx); err == nil {
		t.Error("begin on a closed pool succeeded")
	}
}

// Formatting an account never shows its external ID.
// db migrate as the runtime role, on a database whose migrations table it
// has no rights on, fails with a hint to use the migrate role.
func TestMigrateAsRuntimeRoleHints(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	if _, err := open(t, db.migrateURL, nil).Migrate(ctx, ""); err != nil {
		t.Fatal(err)
	}
	_, err := open(t, db.runtimeURL, nil).Migrate(ctx, "")
	if err == nil {
		t.Fatal("runtime role migrated")
	}
	if !errors.Is(err, ErrNotMigrateRole) || sqlState(err) != "42501" {
		t.Errorf("want the migrate-role hint and the cause: %v (SQLSTATE %q)", err, sqlState(err))
	}
	for _, want := range []string{"permission denied for table " + MigrationsTable, "run `simple-change db migrate` as the migrate role"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), testCluster.runtimePW) {
		t.Errorf("error shows the password: %v", err)
	}
	if e := migrateErr(errors.New("other")); errors.Is(e, ErrNotMigrateRole) {
		t.Error("hint added to a non-permission error")
	}
}
