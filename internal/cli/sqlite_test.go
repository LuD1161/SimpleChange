package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
)

// migratedSQLite points SIMPLE_CHANGE_DATABASE_URL at a new SQLite file,
// migrates it with `db migrate`, and returns the file's path.
func migratedSQLite(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "db", "simplechange.db")
	t.Setenv(pgstore.URLEnv, "sqlite://"+path)
	tel := filepath.Join(t.TempDir(), "tel.jsonl")
	if r := sc(t, "db", "migrate", "--telemetry", tel); r.code != 0 || !strings.Contains(r.stdout, "schema is now at version") {
		t.Fatalf("migrate: %s%s", r.stdout, r.stderr)
	}
	s := readSummaries(t, tel)[0]
	if s.Store["backend"] != "sqlite" || s.Store["migrations_applied"] != float64(5) || s.Store["sqlite_db_bytes"].(float64) == 0 {
		t.Errorf("migrate telemetry %v", s.Store)
	}
	if r := sc(t, "db", "migrate", "--telemetry", "off"); r.code != 0 || !strings.Contains(r.stdout, "schema is up to date") {
		t.Fatalf("second migrate: %s%s", r.stdout, r.stderr)
	}
	return path
}

// Retention on SQLite: the same output as on the JSONL store.
func TestPruneSQLite(t *testing.T) {
	migratedSQLite(t)
	dry, yes := pruneEndToEnd(t, t.TempDir())
	for _, want := range []string{"would drop timeline rows of 2026-06 (1 rows)", "would drop sessions of 2026-06 (1 sessions)", "dry run: nothing changed",
		"would drop 1 raw CloudTrail records of those rows"} {
		if !strings.Contains(dry, want) {
			t.Errorf("dry run lacks %q:\n%s", want, dry)
		}
	}
	if !strings.Contains(yes, "dropped timeline rows of 2026-06 (1 rows)") {
		t.Errorf("--yes:\n%s", yes)
	}
}

// A file with no schema is refused, as a Postgres database without one is;
// a malformed sqlite: URL is a usage error.
func TestSQLiteSchemaAndURL(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(pgstore.URLEnv, "")
	r := sc(t, "timeline", "export", "--state", filepath.Join(dir, "s.jsonl"), "--telemetry", "off", "--db", "sqlite://"+filepath.Join(dir, "empty.db"))
	if r.code == 0 || !strings.Contains(r.stderr, "db migrate") {
		t.Errorf("no file: code %d, stderr %q", r.code, r.stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "empty.db")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a read command created the database file")
	}
	// An empty file (no schema) is refused the same way.
	if err := os.WriteFile(filepath.Join(dir, "empty.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r = sc(t, "timeline", "export", "--state", filepath.Join(dir, "s.jsonl"), "--telemetry", "off", "--db", "sqlite://"+filepath.Join(dir, "empty.db"))
	if r.code == 0 || !strings.Contains(r.stderr, "db migrate") {
		t.Errorf("no schema: code %d, stderr %q", r.code, r.stderr)
	}
	r = sc(t, "timeline", "export", "--state", filepath.Join(dir, "s.jsonl"), "--telemetry", "off", "--db", "sqlite://host/x.db")
	if r.code != 2 || !strings.Contains(r.stderr, "host part") {
		t.Errorf("bad URL: code %d, stderr %q", r.code, r.stderr)
	}
	r = sc(t, "db", "migrate", "--telemetry", "off", "--db", "sqlite:///x.db?mode=ro")
	if r.code != 2 {
		t.Errorf("bad migrate URL: code %d, stderr %q", r.code, r.stderr)
	}
}

// --sqlite-cache-mb must be at least 1, and a smaller cache still ingests;
// the run ends with the WAL truncated.
func TestSQLiteCacheFlag(t *testing.T) {
	path := migratedSQLite(t)
	dir := t.TempDir()
	state := filepath.Join(dir, "s.jsonl")
	args := append([]string{"timeline", "ingest", "--state", state, "--telemetry", "off"}, fixtureInputs(t)...)
	if r := sc(t, append(args, "--sqlite-cache-mb", "0")...); r.code != 2 || !strings.Contains(r.stderr, "--sqlite-cache-mb") {
		t.Errorf("--sqlite-cache-mb 0: code %d, stderr %q", r.code, r.stderr)
	}
	if r := sc(t, append(args, "--sqlite-cache-mb", "1")...); r.code != 0 {
		t.Errorf("--sqlite-cache-mb 1 ingest: %s", r.stderr)
	}
	if fi, err := os.Stat(path + "-wal"); err == nil && fi.Size() != 0 {
		t.Errorf("-wal is %d bytes after ingest, want 0 or absent", fi.Size())
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() == 0 {
		t.Errorf("database after ingest: %v %v", fi, err)
	}
}

// serve's database source over SQLite changes generation when the data does.
func TestDBSourceGenerationSQLite(t *testing.T) {
	path := migratedSQLite(t)
	ctx := context.Background()
	d, err := sqlitestore.Open(ctx, path, sqlitestore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	src := instrumentedSource{Source: &dbSource{st: d, db: d}, tel: &telemetry.Store{}}
	_, g0 := src.Current()
	if _, err := d.BumpGeneration(ctx, "local"); err != nil {
		t.Fatal(err)
	}
	if _, g := src.Current(); g <= g0 {
		t.Errorf("generation did not move after a write: %d then %d", g0, g)
	}
}

// An ingest into a database raises the collector's target (ingestGCPercent)
// for the run, says so in telemetry, and restores the previous target after;
// a GOGC variable wins and nothing is set.
func TestIngestGCPercent(t *testing.T) {
	migratedSQLite(t)
	dir := t.TempDir()
	tel := filepath.Join(dir, "tel.jsonl")
	ingest := func() telemetry.Summary {
		t.Helper()
		_ = os.Remove(tel)
		args := append([]string{"timeline", "ingest", "--state", filepath.Join(dir, "s.jsonl"), "--telemetry", tel}, fixtureInputs(t)...)
		if r := sc(t, args...); r.code != 0 {
			t.Fatalf("ingest: %d %s", r.code, r.stderr)
		}
		return readSummaries(t, tel)[0]
	}
	before := debug.SetGCPercent(100)
	defer debug.SetGCPercent(before)
	t.Setenv("GOGC", "")
	s := ingest()
	if s.Store["gc_percent"] != float64(ingestGCPercent) || s.Store["gc_cycles"] == nil {
		t.Errorf("store telemetry %v", s.Store)
	}
	if got := debug.SetGCPercent(100); got != 100 {
		t.Errorf("GC target left at %d after the run", got)
	}
	t.Setenv("GOGC", "150")
	if s := ingest(); s.Store["gc_percent"] != nil {
		t.Errorf("GOGC set, yet gc_percent %v", s.Store["gc_percent"])
	}
}
