package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/secret"
	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

func TestCheckMergeKeysRefusesDifferentFingerprintKeys(t *testing.T) {
	t.Setenv(secret.EnvKey, "")
	dstDir, srcDir := t.TempDir(), t.TempDir()
	mustKey(t, dstDir)
	mustKey(t, srcDir)
	o := &dbMergeOpts{
		common:    common{state: filepath.Join(dstDir, "timeline.jsonl")},
		from:      multi{"sqlite:///part.db"},
		fromState: multi{filepath.Join(srcDir, "timeline.jsonl")},
	}
	if err := checkMergeKeys(o); err == nil || !strings.Contains(err.Error(), "fingerprint.key") {
		t.Fatalf("different fingerprint keys: %v", err)
	}

	// The same key in both state directories is accepted.
	dstKey, err := os.ReadFile(filepath.Join(dstDir, secret.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, secret.KeyFile), dstKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkMergeKeys(o); err != nil {
		t.Fatalf("matching fingerprint keys: %v", err)
	}
}

func migrateForMerge(t *testing.T, path string) {
	t.Helper()
	if r := sc(t, "db", "migrate", "--db", "sqlite://"+path, "--telemetry", "off"); r.code != 0 {
		t.Fatalf("migrate %s: %s%s", path, r.stdout, r.stderr)
	}
}

func ingestForMerge(t *testing.T, path, state string, inputs []string) {
	t.Helper()
	args := append([]string{"timeline", "ingest", "--db", "sqlite://" + path, "--state", state, "--telemetry", "off"}, inputs...)
	if r := sc(t, args...); r.code != 0 {
		t.Fatalf("ingest %s: %s%s", path, r.stdout, r.stderr)
	}
}

// sqliteMergeContents reads the rows (keyed by tenant, event id and subject)
// and number of sessions of one SQLite store.
func sqliteMergeContents(t *testing.T, path string) (map[string]int, int) {
	t.Helper()
	ctx := context.Background()
	d, err := sqlitestore.Open(ctx, path, sqlitestore.Options{})
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer d.Close()
	rows := map[string]int{}
	if err := d.EventRows(ctx, "local", func(page []timeline.Row) error {
		for _, r := range page {
			rows[r.SourceTenant+"|"+r.SourceEventID+"|"+r.Subject]++
		}
		return nil
	}); err != nil {
		t.Fatalf("rows %s: %v", path, err)
	}
	sessions := 0
	if err := d.WalkSessions(ctx, "local", 1000, func(ss []timeline.Session) error {
		sessions += len(ss)
		return nil
	}); err != nil {
		t.Fatalf("sessions %s: %v", path, err)
	}
	return rows, sessions
}

// Two ingested SQLite parts merge into a third: every row and the reachable
// sessions arrive, the summary line and telemetry record the work, the
// source parts are unchanged, and a second merge is a safe no-op.
func TestDBMergeSQLite(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	t.Setenv(secret.EnvKey, "")
	dir := t.TempDir()
	part1 := filepath.Join(dir, "part1.db")
	part2 := filepath.Join(dir, "part2.db")
	dest := filepath.Join(dir, "dest.db")
	for _, p := range []string{part1, part2, dest} {
		migrateForMerge(t, p)
	}
	inputs := fixtureInputs(t)
	var a, b []string
	for i := 0; i+1 < len(inputs); i += 2 {
		if (i/2)%2 == 0 {
			a = append(a, inputs[i], inputs[i+1])
		} else {
			b = append(b, inputs[i], inputs[i+1])
		}
	}
	state1 := filepath.Join(dir, "s1", "s.jsonl")
	state2 := filepath.Join(dir, "s2", "s.jsonl")
	stateDest := filepath.Join(dir, "dst", "s.jsonl")
	ingestForMerge(t, part1, state1, a)
	ingestForMerge(t, part2, state2, b)
	key, err := os.ReadFile(filepath.Join(dir, "s1", secret.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{state2, stateDest} {
		if err := os.MkdirAll(filepath.Dir(state), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(filepath.Dir(state), secret.KeyFile), key, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	rows1, _ := sqliteMergeContents(t, part1)
	rows2, _ := sqliteMergeContents(t, part2)
	if len(rows1) == 0 || len(rows2) == 0 {
		t.Fatalf("fixtures gave %d and %d rows", len(rows1), len(rows2))
	}
	tel := filepath.Join(dir, "tel.jsonl")
	r := sc(t, "db", "merge", "--state", stateDest, "--db", "sqlite://"+dest,
		"--from", "sqlite://"+part1, "--from-state", state1,
		"--from", "sqlite://"+part2, "--from-state", state2,
		"--batch-size", "7", "--telemetry", tel)
	if r.code != 0 || !strings.HasPrefix(r.stdout, "merged 2 SQLite part stores: ") {
		t.Fatalf("merge: code %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	destRows, destSessions := sqliteMergeContents(t, dest)
	if len(destRows) != len(rows1)+len(rows2) {
		t.Errorf("merged rows = %d, want %d + %d", len(destRows), len(rows1), len(rows2))
	}
	for k := range rows1 {
		if destRows[k] == 0 {
			t.Errorf("row %s from part 1 missing", k)
		}
	}
	for k := range rows2 {
		if destRows[k] == 0 {
			t.Errorf("row %s from part 2 missing", k)
		}
	}
	if destSessions == 0 {
		t.Error("no sessions reached the destination")
	}
	s := readSummaries(t, tel)[0]
	mergeTel, ok := s.Store["merge"].(map[string]any)
	if !ok {
		t.Fatalf("telemetry has no merge block: %v", s.Store)
	}
	if mergeTel["sources"] != float64(2) || mergeTel["batch_size"] != float64(7) ||
		mergeTel["events"] != float64(len(destRows)) || mergeTel["rows"] != float64(len(destRows)) ||
		mergeTel["sessions"] == nil || mergeTel["duration_us"] == nil {
		t.Errorf("merge telemetry %v", mergeTel)
	}
	if s.Error != "" {
		t.Errorf("merge telemetry error: %s", s.Error)
	}

	// A second merge without --from-state uses the destination state's key
	// for every part, and changes nothing in the destination.
	r = sc(t, "db", "merge", "--state", stateDest, "--db", "sqlite://"+dest,
		"--from", "sqlite://"+part1, "--from", "sqlite://"+part2, "--telemetry", "off")
	if r.code != 0 {
		t.Fatalf("second merge: code %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	again, againSessions := sqliteMergeContents(t, dest)
	if len(again) != len(destRows) || againSessions != destSessions {
		t.Errorf("second merge changed destination: %d rows / %d sessions, before %d / %d",
			len(again), againSessions, len(destRows), destSessions)
	}
}

// Every db merge argument and source error is refused with a clear message.
func TestDBMergeErrors(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	t.Setenv(secret.EnvKey, "")
	dir := t.TempDir()
	dest := filepath.Join(dir, "dest.db")
	migrateForMerge(t, dest)
	otherKeyDir := filepath.Join(dir, "other")
	mustKey(t, otherKeyDir)
	destKeyDir := filepath.Join(dir, "dest")
	mustKey(t, destKeyDir)
	notADB := filepath.Join(dir, "not-a-db.db")
	if err := os.WriteFile(notADB, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	badKeyDir := filepath.Join(dir, "badkey")
	if err := os.MkdirAll(badKeyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(badKeyDir, secret.KeyFile), []byte("not-hex\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unmigrated := filepath.Join(dir, "unmigrated.db")
	if err := os.WriteFile(unmigrated, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	base := []string{"db", "merge", "--db", "sqlite://" + dest, "--telemetry", "off"}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }
	cases := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"no from", with(), 2, "at least one --from"},
		{"from-state count", with("--state", filepath.Join(destKeyDir, "s.jsonl"), "--from", "sqlite://"+dest,
			"--from-state", filepath.Join(dir, "a", "s.jsonl"), "--from-state", filepath.Join(dir, "b", "s.jsonl")), 2, "repeat --from-state"},
		{"batch size", with("--from", "sqlite://"+dest, "--batch-size", "0"), 2, "--batch-size must be positive"},
		{"jsonl destination", []string{"db", "merge", "--db", "jsonl", "--from", "sqlite://" + dest, "--telemetry", "off"}, 2, "destination must be a SQLite database"},
		{"postgres destination", []string{"db", "merge", "--db", "postgres://u:p@h/d", "--from", "sqlite://" + dest, "--telemetry", "off"}, 2, "destination must be SQLite"},
		{"bad source url", with("--from", "postgres://u:p@h/d"), 2, "each --from must be a SQLite URL"},
		{"missing source", with("--from", "sqlite://"+filepath.Join(dir, "missing.db")), 1, "source 1"},
		{"directory source", with("--from", "sqlite://"+dir), 1, "not a regular file"},
		{"unreadable source", with("--from", "sqlite://"+notADB), 1, "source 1"},
		{"same file", with("--from", "sqlite://"+dest), 1, "same file"},
		{"different keys", with("--state", filepath.Join(destKeyDir, "s.jsonl"),
			"--from", "sqlite://"+dest, "--from-state", filepath.Join(otherKeyDir, "s.jsonl")), 2, "same fingerprint.key"},
		{"bad destination key", with("--state", filepath.Join(badKeyDir, "s.jsonl"), "--from", "sqlite://"+dest), 1, "destination fingerprint key"},
		{"bad source key", with("--state", filepath.Join(destKeyDir, "s.jsonl"),
			"--from", "sqlite://"+dest, "--from-state", filepath.Join(badKeyDir, "s.jsonl")), 1, "source 1 fingerprint key"},
		{"unmigrated destination", []string{"db", "merge", "--db", "sqlite://" + unmigrated, "--state", filepath.Join(destKeyDir, "s.jsonl"),
			"--from", "sqlite://" + dest, "--telemetry", "off"}, 1, "schema"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := sc(t, tc.args...)
			if r.code != tc.code || !strings.Contains(r.stderr, tc.want) {
				t.Errorf("code %d, stderr %q; want code %d and %q", r.code, r.stderr, tc.code, tc.want)
			}
		})
	}
}
