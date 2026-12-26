package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/server"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
)

// migratedDB creates a fresh database, migrates it with `db migrate` and
// points SIMPLE_CHANGE_DATABASE_URL at it, or skips the test when no test
// server is configured.
func migratedDB(t *testing.T) string {
	t.Helper()
	admin := os.Getenv("SIMPLE_CHANGE_TEST_DATABASE_URL")
	if admin == "" {
		t.Skip("set SIMPLE_CHANGE_TEST_DATABASE_URL to run the Postgres integration tests")
	}
	ctx := context.Background()
	rb := make([]byte, 5)
	_, _ = rand.Read(rb)
	name := "sc_cli_test_" + hex.EncodeToString(rb)
	exec := func(stmt string) {
		t.Helper()
		conn, err := pgx.Connect(ctx, admin)
		if err != nil {
			t.Fatal(pgstore.RedactURL(err.Error()))
		}
		defer func() { _ = conn.Close(ctx) }()
		if _, err := conn.Exec(ctx, stmt); err != nil {
			t.Fatalf("%s: %v", stmt, err)
		}
	}
	exec("CREATE DATABASE " + name)
	t.Cleanup(func() { exec("DROP DATABASE IF EXISTS " + name + " WITH (FORCE)") })
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	t.Setenv(pgstore.URLEnv, u.String())
	if r := sc(t, "db", "migrate", "--telemetry", "off"); r.code != 0 {
		t.Fatalf("migrate: %s", r.stderr)
	}
	return u.String()
}

// The same inputs give byte-identical exports and attribution on the JSONL
// store and on Postgres (ADR-0005), and a second ingest of the same inputs
// is all deduplicated.
func TestPostgresMatchesJSONL(t *testing.T) {
	dbMatchesJSONL(t, "postgres", func(t *testing.T) { migratedDB(t) })
}

// The same on SQLite (ADR-0006).
func TestSQLiteMatchesJSONL(t *testing.T) {
	dbMatchesJSONL(t, "sqlite", func(t *testing.T) { migratedSQLite(t) })
}

func dbMatchesJSONL(t *testing.T, backend string, migrate func(t *testing.T)) {
	in := fixtureInputs(t)
	dir := t.TempDir()
	state := filepath.Join(dir, "jsonl", "timeline.jsonl")
	pgState := filepath.Join(dir, "pg", "timeline.jsonl")
	args := func(cmd []string, st string, extra ...string) []string {
		a := append(append([]string{}, cmd...), "--state", st)
		return append(a, extra...)
	}
	ingest := []string{"timeline", "ingest"}

	// JSONL first, with no database configured.
	t.Setenv(pgstore.URLEnv, "")
	if r := sc(t, args(ingest, state, append([]string{"--telemetry", "off"}, in...)...)...); r.code != 0 {
		t.Fatalf("jsonl ingest: %s", r.stderr)
	}
	jsonlExport, jsonlAttrib := filepath.Join(dir, "jsonl.pred"), filepath.Join(dir, "jsonl.attr")
	if r := sc(t, args([]string{"timeline", "export"}, state, "--telemetry", "off", "--out", jsonlExport)...); r.code != 0 {
		t.Fatal(r.stderr)
	}
	if r := sc(t, args([]string{"timeline", "attribute"}, state, "--telemetry", "off", "--out", jsonlAttrib)...); r.code != 0 {
		t.Fatal(r.stderr)
	}

	migrate(t)
	tel := filepath.Join(dir, "tel.jsonl")
	for pass := range 2 {
		r := sc(t, args(ingest, pgState, append([]string{"--telemetry", tel, "--batch-size", "3"}, in...)...)...)
		if r.code != 0 {
			t.Fatalf("pg ingest %d: %s", pass, r.stderr)
		}
	}
	if _, err := os.Stat(pgState); err == nil {
		t.Error("the Postgres ingest wrote a snapshot file")
	}
	pgExport, pgAttrib := filepath.Join(dir, "pg.pred"), filepath.Join(dir, "pg.attr")
	if r := sc(t, args([]string{"timeline", "export"}, pgState, "--telemetry", tel, "--out", pgExport)...); r.code != 0 {
		t.Fatal(r.stderr)
	}
	if r := sc(t, args([]string{"timeline", "attribute"}, pgState, "--telemetry", "off", "--out", pgAttrib)...); r.code != 0 {
		t.Fatal(r.stderr)
	}
	for _, pair := range [][2]string{{jsonlExport, pgExport}, {jsonlAttrib, pgAttrib}} {
		a, _ := os.ReadFile(pair[0])
		b, _ := os.ReadFile(pair[1])
		if len(a) == 0 || string(a) != string(b) {
			t.Errorf("%s and %s differ (%d and %d bytes)", filepath.Base(pair[0]), filepath.Base(pair[1]), len(a), len(b))
		}
	}
	s := readSummaries(t, tel)
	if len(s) != 3 {
		t.Fatalf("%d summaries", len(s))
	}
	first, second, export := s[0], s[1], s[2]
	if first.Store["backend"] != backend || first.Store["batches"].(float64) < 2 || first.Run.PeakRSSBytes == 0 {
		t.Errorf("first ingest store telemetry %v", first.Store)
	}
	switch backend {
	case "postgres":
		if first.Store["default_partition_rows"] != float64(0) || first.Store["partitions_ensured"].(float64) < 1 {
			t.Errorf("first ingest Postgres telemetry %v", first.Store)
		}
	case "sqlite":
		if first.Store["sqlite_write_txs"].(float64) < 2 || first.Store["sqlite_busy_retries"] != float64(0) || first.Store["sqlite_db_bytes"].(float64) == 0 {
			t.Errorf("first ingest SQLite telemetry %v", first.Store)
		}
	}
	if w := first.Ingest["rows_written"]; w == 0 || second.Ingest["rows_written"] != 0 || second.Ingest["rows_deduplicated"] < w {
		t.Errorf("second ingest not deduplicated: first %v second %v", first.Ingest, second.Ingest)
	}
	if export.Store["backend"] != backend || export.Store["entity_reads"].(float64) == 0 {
		t.Errorf("export store telemetry %v", export.Store)
	}
	for _, line := range s {
		for _, a := range line.Run.Args {
			if strings.Contains(a, "postgres://") || strings.Contains(a, "sqlite:") {
				t.Error("telemetry holds the URL")
			}
		}
	}
}

// Without the schema, commands refuse to run rather than migrate.
func TestPostgresSchemaBehind(t *testing.T) {
	raw := migratedDB(t)
	u, _ := url.Parse(raw)
	conn, err := pgx.Connect(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(context.Background(), `DELETE FROM schema_migrations WHERE version_id > 20261219200000`); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close(context.Background())
	r := sc(t, "timeline", "export", "--state", filepath.Join(t.TempDir(), "s.jsonl"), "--telemetry", "off", "--db", u.String())
	if r.code == 0 || !strings.Contains(r.stderr, "db migrate") {
		t.Errorf("code %d, stderr %q", r.code, r.stderr)
	}
	if pw, ok := u.User.Password(); ok && strings.Contains(r.stderr, pw) {
		t.Error("stderr shows the password")
	}
}

// serve's Postgres source changes generation when the data does.
func TestDBSourceGeneration(t *testing.T) {
	raw := migratedDB(t)
	ctx := context.Background()
	d, err := pgstore.Open(ctx, raw, pgstore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	src := instrumentedSource{Source: &dbSource{st: d, db: d}, tel: &telemetry.Store{}}
	st, g0 := src.Current()
	if _, g := src.Current(); g != g0 {
		t.Errorf("generation moved with no write: %d then %d", g0, g)
	}
	if _, err := d.BumpGeneration(ctx, "local"); err != nil {
		t.Fatal(err)
	}
	if _, g := src.Current(); g <= g0 {
		t.Errorf("generation did not move after a write: %d then %d", g0, g)
	}
	if _, err := st.EntityRows(ctx, "local", "x"); err != nil {
		t.Fatal(err)
	}
	if src.tel.EntityReads.Load() != 1 {
		t.Error("entity read not counted")
	}
	// A failed read keeps the last generation.
	_, last := src.Current()
	d.Close()
	if _, g := src.Current(); g != last {
		t.Errorf("generation after a failed read %d, want %d", g, last)
	}
	var _ server.Source = src
}

func TestBatchSizeFlag(t *testing.T) {
	r := sc(t, "timeline", "ingest", "--in", "x", "--batch-size", "0", "--telemetry", "off")
	if r.code != 2 || !strings.Contains(r.stderr, "--batch-size") {
		t.Errorf("code %d, stderr %q", r.code, r.stderr)
	}
}

// Timeline commands read the database keys of the config file, as
// db migrate does: a bad key fails them, a good one is used.
func TestTimelineCommandsReadDatabaseConfig(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"database":{"connect_timeout":"never"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(pgstore.URLEnv, "postgres://app@127.0.0.1:1/sc")
	for _, args := range [][]string{
		{"timeline", "export", "--out", filepath.Join(dir, "p.jsonl")},
		{"timeline", "attribute"},
		{"timeline", "show", "--entity", "x"},
		{"timeline", "ingest", "--in", filepath.Join(dir, "none.jsonl")},
	} {
		r := sc(t, append(args, "--telemetry", "off", "--config", bad)...)
		if r.code != 1 || !strings.Contains(r.stderr, "connect_timeout") {
			t.Errorf("%v: code %d, stderr %q", args, r.code, r.stderr)
		}
	}
	migratedDB(t)
	good := filepath.Join(dir, "good.json")
	if err := os.WriteFile(good, []byte(`{"database":{"max_conns":1,"connect_timeout":"5s"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r := sc(t, append([]string{"timeline", "ingest", "--telemetry", "off", "--config", good}, fixtureInputs(t)...)...)
	if r.code != 0 {
		t.Fatalf("ingest with one connection: %s", r.stderr)
	}
	if r := sc(t, "timeline", "export", "--telemetry", "off", "--config", good, "--out", filepath.Join(dir, "p.jsonl")); r.code != 0 {
		t.Errorf("export: %s", r.stderr)
	}
}
