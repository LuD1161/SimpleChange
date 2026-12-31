package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
)

// readSummaries returns every telemetry line in path.
func readSummaries(t *testing.T, path string) []telemetry.Summary {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []telemetry.Summary
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var s telemetry.Summary
		if err := json.Unmarshal([]byte(line), &s); err != nil {
			t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func TestRedactArgs(t *testing.T) {
	in := []string{"db", "migrate", "--db", "postgres://u:pw@h/d", "-db=postgres://u:pw@h/d", "--telemetry", "x", "--db"}
	got := redactArgs(in)
	want := []string{"db", "migrate", "--db", redactedArg, "-db=" + redactedArg, "--telemetry", "x", "--db"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if in[3] != "postgres://u:pw@h/d" {
		t.Error("redactArgs changed its input")
	}
}

// With no database URL, db migrate creates and migrates the default store;
// the JSONL snapshot has no schema to migrate.
func TestDBMigrateDefault(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	t.Chdir(t.TempDir())
	tel := filepath.Join(t.TempDir(), "tel.jsonl")
	r := sc(t, "db", "migrate", "--telemetry", tel)
	if r.code != 0 || !strings.Contains(r.stdout, "schema is now at version") {
		t.Fatalf("code %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	fi, err := os.Stat(defaultDBPath(DefaultState))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("default store: %v %v", fi, err)
	}
	s := readSummaries(t, tel)[0]
	if s.Store["backend"] != "sqlite" || s.Store["default_store"] != true || s.Error != "" || s.Run.Command != "db migrate" {
		t.Errorf("summary %+v", s)
	}
	if r := sc(t, "db", "migrate", "--telemetry", tel); r.code != 0 || !strings.Contains(r.stdout, "up to date") {
		t.Errorf("rerun: %d %q %q", r.code, r.stdout, r.stderr)
	}
	r = sc(t, "db", "migrate", "--db", "jsonl", "--telemetry", tel)
	if r.code != 2 || !strings.Contains(r.stderr, "no schema") {
		t.Fatalf("jsonl: code %d, stderr %q", r.code, r.stderr)
	}
	if s := readSummaries(t, tel)[2]; s.Store["backend"] != "none" || s.Error == "" {
		t.Errorf("jsonl summary %+v", s)
	}
}

func TestDBMigrateBadConfig(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfg, []byte(`{"database":{"connect_timeout":"never"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r := sc(t, "db", "migrate", "--telemetry", "off", "--config", cfg)
	if r.code != 1 || !strings.Contains(r.stderr, "connect_timeout") {
		t.Errorf("code %d, stderr %q", r.code, r.stderr)
	}
}

// Every command's summary line names its store backend.
func TestJSONLBackendInTelemetry(t *testing.T) {
	dir := t.TempDir()
	tel := filepath.Join(dir, "tel.jsonl")
	r := sc(t, "timeline", "export", "--db", "jsonl", "--state", filepath.Join(dir, "none.jsonl"), "--telemetry", tel, "--out", filepath.Join(dir, "p.jsonl"))
	if r.code != 0 {
		t.Fatal(r.stderr)
	}
	// Beside the backend, only the counters every backend reports.
	if s := readSummaries(t, tel)[0]; s.Store["backend"] != "jsonl" || s.Store["entity_reads"] != float64(0) || s.Store["tx_retries"] != nil || s.Run.PeakRSSBytes == 0 {
		t.Errorf("store %v", s.Store)
	}
}

// End to end against a real Postgres (SIMPLE_CHANGE_TEST_DATABASE_URL, see
// docs/postgres.md): migrate a fresh database, grant the runtime role, and
// re-run as a no-op.
func TestDBMigratePostgres(t *testing.T) {
	admin := os.Getenv("SIMPLE_CHANGE_TEST_DATABASE_URL")
	if admin == "" {
		t.Skip("set SIMPLE_CHANGE_TEST_DATABASE_URL to run the Postgres integration tests")
	}
	ctx := context.Background()
	rb := make([]byte, 5)
	_, _ = rand.Read(rb)
	suffix := hex.EncodeToString(rb)
	dbName, role := "sc_cli_test_"+suffix, "sc_cli_runtime_"+suffix
	exec := func(stmts ...string) {
		t.Helper()
		conn, err := pgx.Connect(ctx, admin)
		if err != nil {
			t.Fatal(pgstore.RedactURL(err.Error()))
		}
		defer func() { _ = conn.Close(ctx) }()
		for _, s := range stmts {
			if _, err := conn.Exec(ctx, s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
	}
	exec("CREATE DATABASE "+dbName, "CREATE ROLE "+role+" NOLOGIN")
	t.Cleanup(func() { exec("DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)", "DROP ROLE IF EXISTS "+role) })
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + dbName
	t.Setenv(pgstore.URLEnv, u.String())

	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"database":{"max_conns":2,"connect_timeout":"5s","runtime_role":"`+role+`"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tel := filepath.Join(dir, "tel.jsonl")
	r := sc(t, "db", "migrate", "--telemetry", tel, "--config", cfg)
	if r.code != 0 || !strings.Contains(r.stdout, "applied 20261219200000_accounts_cursors_generation.sql") ||
		!strings.Contains(r.stdout, "schema is now at version 20261231000200") || !strings.Contains(r.stdout, "granted "+role) {
		t.Fatalf("first run: code %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	r = sc(t, "db", "migrate", "--telemetry", tel)
	if r.code != 0 || r.stdout != "schema is up to date at version 20261231000200\n" {
		t.Fatalf("re-run: code %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	s := readSummaries(t, tel)
	if len(s) != 2 {
		t.Fatalf("%d summaries", len(s))
	}
	// JSON numbers decode as float64.
	if s[0].Store["backend"] != "postgres" || s[0].Store["migrations_applied"] != float64(14) || s[0].Store["runtime_grants"] != float64(25) ||
		s[1].Store["migrations_applied"] != float64(0) || s[1].Store["schema_version"] != float64(20261231000200) {
		t.Errorf("store telemetry %v / %v", s[0].Store, s[1].Store)
	}
	b, _ := os.ReadFile(tel)
	if pw, ok := u.User.Password(); ok && strings.Contains(string(b), pw) {
		t.Error("telemetry holds the password")
	}
	// A database a newer binary migrated is refused by a writing command
	// before it writes, and still read by a reading one (ADR-0022).
	conn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(pgstore.RedactURL(err.Error()))
	}
	if _, err := conn.Exec(ctx, `INSERT INTO `+pgstore.MigrationsTable+` (version_id, is_applied) VALUES (29990101000000, true)`); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close(ctx)
	in := filepath.Join(dir, "in.jsonl")
	if err := os.WriteFile(in, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r = sc(t, "timeline", "ingest", "--state", filepath.Join(dir, "s.jsonl"), "--telemetry", "off", "--in", in)
	if r.code == 0 || !strings.Contains(r.stderr, "newer than this binary") {
		t.Errorf("ingest into a newer schema: code %d\n%s", r.code, r.stderr)
	}
	r = sc(t, "timeline", "show", "--state", filepath.Join(dir, "s.jsonl"), "--telemetry", "off")
	if strings.Contains(r.stderr, "newer than this binary") {
		t.Errorf("a read refused: %s", r.stderr)
	}
}
