package pgstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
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
	timelineFile  = "20261219210000_timeline_sessions_coverage.sql"
	droppedFile   = "20261224000000_dropped_writes.sql"
	sessionsFile  = "20261224010000_sessions_by_arn.sql"
	rawFile       = "20261225000000_raw_records.sql"
	latestVersion = int64(20261225000000)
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
	if len(res.Applied) != 5 || res.Applied[0].Version != firstVersion || res.Applied[0].File != firstFile ||
		res.Applied[1].File != timelineFile || res.Applied[2].File != droppedFile || res.Applied[3].File != sessionsFile ||
		res.Applied[4].File != rawFile || res.Version != latestVersion {
		t.Fatalf("first run: %+v", res)
	}
	wantGrants := []string{"sc_aws_accounts", "sc_coverage", "sc_dropped_writes", "sc_ingest_cursors", "sc_org_generation", "sc_raw_records", "sc_sts_sessions", "sc_timeline_rows", MigrationsTable}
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
	// 8 tables, the migrations table, EXECUTE on sc_ensure_month and SELECT
	// on the two DEFAULT partitions.
	if snap["migrations_applied"] != uint64(5) || snap["schema_version"] != latestVersion || snap["runtime_grants"] != uint64(12) {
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
	if total != 5 {
		t.Errorf("%d migrations applied, want each of the 5 once", total)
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
	// 8 tables plus the two DEFAULT partitions (monthly partitions are
	// created by ingest, not by migrate).
	if tables != 10 {
		t.Errorf("%d sc_ tables, want 10", tables)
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
		`ALTER TABLE sc_sts_sessions DETACH PARTITION sc_sts_sessions_default`,
		`DROP TABLE sc_sts_sessions`,
		`CREATE INDEX ON sc_sts_sessions (session_name)`,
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

func TestAccounts(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	first := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	a := account(org, acct, "us-west-2", "us-east-1", "us-west-2")
	a.ConnectedAt = first
	if ins, err := d.UpsertAccount(ctx, a); err != nil || !ins {
		t.Fatalf("insert: %v %v", ins, err)
	}
	a.Regions, a.ConnectedAt = []string{"eu-central-1"}, first.Add(time.Hour)
	a.ExternalID = "ext-00000000-0000-4000-8000-000000000002"
	if ins, err := d.UpsertAccount(ctx, a); err != nil || ins {
		t.Fatalf("update: %v %v", ins, err)
	}
	if _, err := d.UpsertAccount(ctx, account(org, acct2)); err != nil {
		t.Fatal(err)
	}
	// The same account id under another organisation is another row.
	if ins, err := d.UpsertAccount(ctx, account(orgB, acct, "us-east-1")); err != nil || !ins {
		t.Fatalf("other org: %v %v", ins, err)
	}
	got, err := d.Accounts(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].AccountID != acct || got[1].AccountID != acct2 {
		t.Fatalf("org a: %+v", got)
	}
	g := got[0]
	if !slices.Equal(g.Regions, []string{"eu-central-1"}) || !g.ConnectedAt.Equal(first) || g.ExternalID != a.ExternalID || g.OrgID != org {
		t.Errorf("update kept the wrong fields: %+v", g)
	}
	if len(got[1].Regions) != 0 || got[1].Regions == nil {
		t.Errorf("no regions should read as an empty list: %#v", got[1].Regions)
	}
	b, err := d.Accounts(ctx, orgB)
	if err != nil || len(b) != 1 || !slices.Equal(b[0].Regions, []string{"us-east-1"}) {
		t.Errorf("org b: %+v %v", b, err)
	}
	if none, err := d.Accounts(ctx, "org-none"); err != nil || len(none) != 0 {
		t.Errorf("unknown org: %+v %v", none, err)
	}
	// unique (org_id, account_id) holds for any writer, not only the upsert.
	_, err = d.pool.Exec(ctx, `INSERT INTO sc_aws_accounts (org_id, account_id, role_arn, external_id, connected_at) VALUES ($1, $2, $3, 'x', now())`, org, acct, a.RoleARN)
	if sqlState(err) != "23505" { // unique_violation
		t.Errorf("duplicate (org_id, account_id): %v, want a unique violation", err)
	}
	// A zero ConnectedAt is the time of the call.
	before := time.Now().Add(-time.Minute)
	if _, err := d.UpsertAccount(ctx, account("org-c", acct)); err != nil {
		t.Fatal(err)
	}
	if c, _ := d.Accounts(ctx, "org-c"); len(c) != 1 || c[0].ConnectedAt.Before(before) {
		t.Errorf("default connected_at: %+v", c)
	}
}

func TestAccountValidate(t *testing.T) {
	ok := account(org, acct, "us-east-1", "us-gov-west-1", "cn-north-1")
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(a *Account){
		"org":          func(a *Account) { a.OrgID = "" },
		"12 digits":    func(a *Account) { a.AccountID = "1111" },
		"role ARN":     func(a *Account) { a.RoleARN = "arn:aws:iam::111111111111:user/someone" },
		"must be in":   func(a *Account) { a.RoleARN = "arn:aws:iam::222222222222:role/simple-change-read" },
		"external ID":  func(a *Account) { a.ExternalID = "" },
		"not a region": func(a *Account) { a.Regions = []string{"us-east-1", "everywhere"} },
	} {
		a := ok
		mut(&a)
		err := a.Validate()
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestScope(t *testing.T) {
	if s, err := Scope(acct, "us-east-1", "management"); err != nil || s != acct+"/us-east-1/management" {
		t.Errorf("%q %v", s, err)
	}
	for _, c := range [][3]string{{"1", "us-east-1", "data"}, {acct, "nowhere", "data"}, {acct, "us-east-1", ""}, {acct, "us-east-1", "a/b"}} {
		if _, err := Scope(c[0], c[1], c[2]); err == nil {
			t.Errorf("%v accepted", c)
		}
	}
}

func TestCursors(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	scope, _ := Scope(acct, "us-east-1", "management")
	scope2, _ := Scope(acct, "eu-west-1", "data")
	if _, ok, err := d.GetCursor(ctx, org, src, scope); err != nil || ok {
		t.Fatalf("missing cursor: %v %v", ok, err)
	}
	at := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	c := Cursor{OrgID: org, Source: src, Scope: scope, Cursor: `{"next_token":"page-2"}`, UpdatedAt: at}
	if err := d.SaveCursor(ctx, c); err != nil {
		t.Fatal(err)
	}
	c.Cursor, c.LastError, c.UpdatedAt = `{"next_token":"page-3"}`, "ThrottlingException: rate exceeded", at.Add(time.Minute)
	if err := d.SaveCursor(ctx, c); err != nil {
		t.Fatal(err)
	}
	got, ok, err := d.GetCursor(ctx, org, src, scope)
	if err != nil || !ok || got.Cursor != c.Cursor || got.LastError != c.LastError || !got.UpdatedAt.Equal(c.UpdatedAt) || got.Scope != scope {
		t.Fatalf("get: %+v %v %v", got, ok, err)
	}
	if err := d.SaveCursor(ctx, Cursor{OrgID: org, Source: src, Scope: scope2, Cursor: "t0"}); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveCursor(ctx, Cursor{OrgID: orgB, Source: src, Scope: scope, Cursor: "b"}); err != nil {
		t.Fatal(err)
	}
	list, err := d.Cursors(ctx, org, src)
	if err != nil || len(list) != 2 || list[0].Scope != scope2 || list[1].Scope != scope || list[0].UpdatedAt.IsZero() {
		t.Errorf("org a cursors: %+v %v", list, err)
	}
	if b, _, _ := d.GetCursor(ctx, orgB, src, scope); b.Cursor != "b" {
		t.Errorf("org b cursor: %+v", b)
	}
	for _, bad := range []Cursor{{Source: src, Scope: scope}, {OrgID: org, Source: src, Scope: acct + "/us-east-1"}, {OrgID: org, Source: src, Scope: "x/us-east-1/data"}} {
		if err := d.SaveCursor(ctx, bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	snap := d.tel.Snapshot()
	saves := snap["cursor_saves"].(map[string]uint64)
	if saves[scope] != 3 || saves[scope2] != 1 || snap["cursor_save_errors"] != uint64(0) {
		t.Errorf("cursor telemetry %v", snap)
	}
}

func TestGeneration(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	if g, err := d.Generation(ctx, org); err != nil || g != 0 {
		t.Fatalf("before any write: %d %v", g, err)
	}
	for want := int64(1); want <= 3; want++ {
		if g, err := d.BumpGeneration(ctx, org); err != nil || g != want {
			t.Fatalf("bump: %d %v, want %d", g, err, want)
		}
	}
	if g, _ := d.BumpGeneration(ctx, orgB); g != 1 {
		t.Errorf("org b starts at 1, got %d", g)
	}
	if g, err := d.Generation(ctx, org); err != nil || g != 3 {
		t.Errorf("read: %d %v", g, err)
	}
	if _, err := d.BumpGeneration(ctx, ""); err == nil {
		t.Error("empty org accepted")
	}
	if d.tel.Snapshot()["generation_bumps"] != uint64(4) {
		t.Errorf("telemetry %v", d.tel.Snapshot())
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
func TestAccountStringMasksExternalID(t *testing.T) {
	a := account(org, acct, "us-east-1")
	a.ExternalID = "ext-id-secret-1234"
	for _, f := range []string{"%v", "%+v", "%s", "%#v"} {
		for _, v := range []any{a, &a} {
			out := fmt.Sprintf(f, v)
			if strings.Contains(out, a.ExternalID) {
				t.Errorf("%s shows the external ID: %s", f, out)
			}
			if !strings.Contains(out, "xxxxx") || !strings.Contains(out, acct) || !strings.Contains(out, a.RoleARN) {
				t.Errorf("%s: %s", f, out)
			}
		}
	}
	if out := fmt.Sprintf("%#v", a); !strings.HasPrefix(out, "pgstore.Account{") {
		t.Errorf("%%#v type name: %s", out)
	}
	if a.ExternalID != "ext-id-secret-1234" {
		t.Error("formatting changed the account")
	}
	empty := Account{AccountID: acct}
	if strings.Contains(empty.String(), "xxxxx") {
		t.Errorf("an empty external ID is shown as masked: %s", empty)
	}
}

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
