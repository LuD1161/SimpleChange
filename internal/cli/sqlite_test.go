package cli

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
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
	if s.Store["backend"] != "sqlite" || s.Store["migrations_applied"] != float64(11) || s.Store["sqlite_db_bytes"].(float64) == 0 {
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

// --sqlite-session-batch: a negative value is refused; sessions a killed
// run left staged are merged by the next command that opens the store (a
// read such as attribute, or an ingest that does not stage), and every
// session a run stages is merged by the time it ends.
func TestSQLiteSessionBatchFlag(t *testing.T) {
	path := migratedSQLite(t)
	ctx := context.Background()
	d, err := sqlitestore.Open(ctx, path, sqlitestore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	d.SetSessionStaging(true)
	left := timeline.Session{Tenant: "111111111111", EventID: "left-staged", Kind: "assumed_role", AccessKeyID: "ASIAEXAMPLELEFT00001",
		IssuedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), RoleARN: "arn:aws:iam::111111111111:role/app",
		SessionARN: "arn:aws:sts::111111111111:assumed-role/app/left"}
	if _, err := d.ReplaceEvents(ctx, []store.EventBatch{{Key: timeline.EventKey{Org: "local", Source: "aws", Tenant: "111111111111", EventID: "left-staged"},
		SessionsOnly: true, Sessions: []timeline.Session{left}}}); err != nil {
		t.Fatal(err)
	}
	d.Close()
	dir := t.TempDir()
	args := append([]string{"timeline", "ingest", "--state", filepath.Join(dir, "s.jsonl"), "--telemetry", "off"}, fixtureInputs(t)...)
	if r := sc(t, append(args, "--sqlite-session-batch", "-1")...); r.code != 2 || !strings.Contains(r.stderr, "--sqlite-session-batch") {
		t.Errorf("--sqlite-session-batch -1: code %d, stderr %q", r.code, r.stderr)
	}
	check := func(run string) {
		t.Helper()
		tel := &sqlitestore.Telemetry{}
		d, err := sqlitestore.Open(ctx, path, sqlitestore.Options{Tel: tel})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		if got, err := d.SessionsByKey(ctx, "local", left.AccessKeyID, time.Time{}, time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil || len(got) != 1 {
			t.Errorf("%s: the session a killed run left staged: %v %v", run, got, err)
		}
		if err := d.MergeSessions(ctx); err != nil || tel.SessionsMerged.Load() != 0 {
			t.Errorf("%s: %d sessions left staged after ingest (%v)", run, tel.SessionsMerged.Load(), err)
		}
	}
	// A reading command merges them when it opens the store.
	if r := sc(t, "timeline", "attribute", "--state", filepath.Join(dir, "s.jsonl"), "--telemetry", "off", "--out", filepath.Join(dir, "a.jsonl")); r.code != 0 {
		t.Fatalf("attribute: %s", r.stderr)
	}
	check("timeline attribute")
	for _, sb := range []string{"0", "1"} {
		if r := sc(t, append(args, "--sqlite-session-batch", sb)...); r.code != 0 {
			t.Fatalf("--sqlite-session-batch %s ingest: %s", sb, r.stderr)
		}
		check("--sqlite-session-batch " + sb)
	}
}

// Staging sessions changes no attribution: the fixtures ingested with
// sessions written in their batches and with a merge after every session
// give byte-identical `timeline attribute` output.
func TestAttributeSameWithSessionStaging(t *testing.T) {
	var outs [][]byte
	for _, sb := range []string{"0", "1"} {
		migratedSQLite(t)
		dir := t.TempDir()
		state := filepath.Join(dir, "s.jsonl")
		args := append([]string{"timeline", "ingest", "--state", state, "--telemetry", "off", "--sqlite-session-batch", sb}, fixtureInputs(t)...)
		if r := sc(t, append(args, "--in", "../attrib/testdata/context.jsonl")...); r.code != 0 {
			t.Fatalf("session batch %s ingest: %s", sb, r.stderr)
		}
		out := filepath.Join(dir, "attr.jsonl")
		r := sc(t, "timeline", "attribute", "--state", state, "--telemetry", "off", "--platform-role", "arn:aws:iam::111111111111:role/remediation-bot", "--out", out)
		if r.code != 0 || !strings.Contains(r.stderr, "attributed 16 events") {
			t.Fatalf("session batch %s attribute: %d %s", sb, r.code, r.stderr)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		outs = append(outs, b)
	}
	if !bytes.Equal(outs[0], outs[1]) {
		t.Errorf("attribution differs with sessions staged:\n%s\nwant\n%s", outs[1], outs[0])
	}
	if !bytes.Contains(outs[0], []byte(`"role_chain"`)) {
		t.Error("no attribution went through a session; the test is vacuous")
	}
}

// A merge that fails when a command opens the store is logged, and the
// command goes on; ingest, which must not write past old staged sessions,
// stops, and so does export, whose links would be missing without a trace.
func TestMergeStagedFailureWarns(t *testing.T) {
	path := migratedSQLite(t)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DROP TABLE sc_sessions_staged`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	state := filepath.Join(dir, "s.jsonl")
	r := sc(t, "timeline", "attribute", "--state", state, "--telemetry", "off", "--out", filepath.Join(dir, "a.jsonl"))
	if r.code != 0 || !strings.Contains(r.stderr, "could not merge the sessions") {
		t.Errorf("attribute: code %d, stderr %q", r.code, r.stderr)
	}
	pred := filepath.Join(dir, "p.jsonl")
	r = sc(t, "timeline", "export", "--state", state, "--telemetry", "off", "--out", pred)
	if _, err := os.Stat(pred); r.code == 0 || !strings.Contains(r.stderr, "actor links would be missing") || !os.IsNotExist(err) {
		t.Errorf("export: code %d, stderr %q, output file: %v", r.code, r.stderr, err)
	}
	args := append([]string{"timeline", "ingest", "--state", state, "--telemetry", "off"}, fixtureInputs(t)...)
	if r := sc(t, args...); r.code == 0 {
		t.Error("ingest went on after its merge failed")
	}
}

// Re-ingesting an input already stored, with sessions staged (the
// default), moves no generation, as when sessions are written with their
// events: staging moves none, and a merge of sessions stored alike changes
// none.
func TestReingestWithStagingMovesNoGeneration(t *testing.T) {
	path := migratedSQLite(t)
	dir := t.TempDir()
	tel := filepath.Join(dir, "tel.jsonl")
	args := append([]string{"timeline", "ingest", "--state", filepath.Join(dir, "s.jsonl"), "--telemetry", tel}, fixtureInputs(t)...)
	args = append(args, "--in", "../attrib/testdata/context.jsonl")
	generation := func() int64 {
		t.Helper()
		d, err := sqlitestore.Open(context.Background(), path, sqlitestore.Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		g, err := d.Generation(context.Background(), "local")
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	if r := sc(t, args...); r.code != 0 {
		t.Fatalf("first ingest: %s", r.stderr)
	}
	g := generation()
	if g == 0 {
		t.Fatal("the first ingest stored nothing; the test is vacuous")
	}
	if r := sc(t, args...); r.code != 0 {
		t.Fatalf("second ingest: %s", r.stderr)
	}
	if again := generation(); again != g {
		t.Errorf("re-ingesting moved the generation from %d to %d", g, again)
	}
	s := readSummaries(t, tel)
	last := s[len(s)-1].Store
	if last["generation_bumps"] != float64(0) || last["sqlite_sessions_merged"] == float64(0) || last["sqlite_sessions_changed"] != float64(0) {
		t.Errorf("second ingest telemetry: generation_bumps %v, sessions merged %v, changed %v",
			last["generation_bumps"], last["sqlite_sessions_merged"], last["sqlite_sessions_changed"])
	}
}

// A SQLite file a newer binary migrated is refused by every command that
// writes it (attribute, db prune --yes, actor set/revoke, backfill store
// mode) before it writes, and still read by reading commands (ADR-0022
// writer schema version).
func TestSQLiteWritableRefusesSchemaAhead(t *testing.T) {
	path := migratedSQLite(t)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO schema_migrations (version_id, is_applied) VALUES (?, 1)`, int64(29990101000000)); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	if r := sc(t, "actor", "list", "--telemetry", "off"); r.code != 0 || strings.Contains(r.stderr, "newer than this binary") {
		t.Errorf("actor list on a newer schema: code %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	for _, args := range [][]string{
		{"timeline", "attribute", "--telemetry", "off", "--out", "-"},
		{"db", "prune", "--telemetry", "off", "--yes"},
		{"actor", "set", "--telemetry", "off", "--by", "admin@example.com", "--principal", "111111111111", "--actor", "person:carol@example.com"},
		{"actor", "revoke", "--telemetry", "off", "--by", "admin@example.com", "--id", "1"},
	} {
		r := sc(t, args...)
		if r.code == 0 || !strings.Contains(r.stderr, "newer than this binary") {
			t.Errorf("%v on a newer schema: code %d\n%s%s", args, r.code, r.stdout, r.stderr)
		}
	}
	// --full attributes in full and writes no answers: reading is allowed.
	if r := sc(t, "timeline", "attribute", "--telemetry", "off", "--full", "--out", "-"); r.code != 0 || strings.Contains(r.stderr, "newer than this binary") {
		t.Errorf("attribute --full on a newer schema: code %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}
