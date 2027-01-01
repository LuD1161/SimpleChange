package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/attrib"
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
		mergeTel["sessions"] == nil || mergeTel["sessions_recent"] == nil || mergeTel["grace_seconds"] != float64(86400) ||
		mergeTel["duration_us"] == nil {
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
		{"session grace", with("--from", "sqlite://"+dest, "--session-grace", "-1s"), 2, "--session-grace must not be negative"},
		{"sqlite cache size", with("--from", "sqlite://"+dest, "--sqlite-cache-mb", "0"), 2, "--sqlite-cache-mb must be at least 1"},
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

// mergeAttributions runs timeline attribute on one SQLite store and returns
// each event's attribution as JSON, keyed by event id, plus how many changes
// have no session behind their access key (no AssumeRole record for it was
// found).
func mergeAttributions(t *testing.T, path, state string) (map[string]string, int) {
	t.Helper()
	out := filepath.Join(t.TempDir(), "attr.jsonl")
	if r := sc(t, "timeline", "attribute", "--db", "sqlite://"+path, "--state", state, "--telemetry", "off", "--out", out); r.code != 0 {
		t.Fatalf("attribute %s: %s%s", path, r.stdout, r.stderr)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	got, noSession := map[string]string{}, 0
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var ev attrib.Event
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatal(err)
		}
		a, err := json.Marshal(ev.Attribution)
		if err != nil {
			t.Fatal(err)
		}
		got[ev.SourceEventID] = string(a)
		if ev.Attribution.Unattributed == attrib.ReasonSelfAssertedSession {
			noSession++
		}
	}
	return got, noSession
}

// One synthetic day split at 12:00 into part A and part B. Some sessions
// start late in A and make their first change early in B. Merging A into
// a destination, then B in a second db merge, must give the same
// attributions as ingesting the whole day into one store, and as merging
// A and B in one call: the late sessions are kept with A because they had
// not expired a session grace before A's newest event.
func TestDBMergeSessionStartsInOnePartUsedInTheNext(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	t.Setenv(secret.EnvKey, "merge-test-fingerprint-key-0001")
	dir := t.TempDir()
	day := time.Date(2026, 10, 10, 0, 0, 0, 0, time.UTC)
	var partA, partB []string
	// Sessions started and used within A, and within B.
	for i := range 4 {
		key, sess := fmt.Sprintf("ASIAEXAMPLEEARLY%04d", i), fmt.Sprintf("early-%d", i)
		partA = append(partA, assumeRoleRec("sess-"+sess, day.Add(9*time.Hour+time.Duration(i)*time.Minute), key, sess),
			tagBucketRec("chg-"+sess, day.Add(9*time.Hour+30*time.Minute+time.Duration(i)*time.Minute), key, sess))
		key, sess = fmt.Sprintf("ASIAEXAMPLELATER%04d", i), fmt.Sprintf("later-%d", i)
		partB = append(partB, assumeRoleRec("sess-"+sess, day.Add(15*time.Hour+time.Duration(i)*time.Minute), key, sess),
			tagBucketRec("chg-"+sess, day.Add(15*time.Hour+30*time.Minute+time.Duration(i)*time.Minute), key, sess))
	}
	// Sessions started in A whose first change is in B.
	for i := range 8 {
		key, sess := fmt.Sprintf("ASIAEXAMPLESPLIT%04d", i), fmt.Sprintf("split-%d", i)
		partA = append(partA, assumeRoleRec("sess-"+sess, day.Add(11*time.Hour+30*time.Minute+time.Duration(3*i)*time.Minute), key, sess))
		partB = append(partB, tagBucketRec("chg-"+sess, day.Add(12*time.Hour+5*time.Minute+time.Duration(3*i)*time.Minute), key, sess))
	}
	// Changes whose key no record issued: no session in every layout.
	for i := range 2 {
		partB = append(partB, tagBucketRec(fmt.Sprintf("chg-unknown-%d", i), day.Add(18*time.Hour+time.Duration(i)*time.Minute),
			fmt.Sprintf("ASIAEXAMPLENONE%05d", i), fmt.Sprintf("unknown-%d", i)))
	}
	fileA := writeRecs(t, dir, "a.jsonl", partA...)
	fileB := writeRecs(t, dir, "b.jsonl", partB...)
	db := func(name string) string {
		p := filepath.Join(dir, name+".db")
		migrateForMerge(t, p)
		return p
	}
	state := func(name string) string { return filepath.Join(dir, name, "s.jsonl") }
	merge := func(dest string, from ...string) {
		t.Helper()
		args := []string{"db", "merge", "--state", state("dest"), "--db", "sqlite://" + dest, "--telemetry", "off"}
		for _, f := range from {
			args = append(args, "--from", "sqlite://"+f)
		}
		if r := sc(t, args...); r.code != 0 {
			t.Fatalf("merge: %s%s", r.stdout, r.stderr)
		}
	}

	whole, a, b := db("whole"), db("a"), db("b")
	ingestForMerge(t, whole, state("whole"), []string{"--in", fileA, "--in", fileB})
	ingestForMerge(t, a, state("a"), []string{"--in", fileA})
	ingestForMerge(t, b, state("b"), []string{"--in", fileB})
	together, apart := db("together"), db("apart")
	merge(together, a, b)
	merge(apart, a)
	merge(apart, b)

	want, wantNone := mergeAttributions(t, whole, state("whole"))
	if len(want) != 18 || wantNone != 2 {
		t.Fatalf("one store: %d events, %d with no session; want 18 and 2", len(want), wantNone)
	}
	for name, path := range map[string]string{"A+B in one merge": together, "A then B": apart} {
		got, none := mergeAttributions(t, path, state(name))
		if none != wantNone {
			t.Errorf("%s: %d changes with no session, one store %d", name, none, wantNone)
		}
		for id, w := range want {
			if got[id] != w {
				t.Errorf("%s: event %s attribution\n got %s\nwant %s", name, id, got[id], w)
			}
		}
		if len(got) != len(want) {
			t.Errorf("%s: %d events, one store %d", name, len(got), len(want))
		}
	}
}
