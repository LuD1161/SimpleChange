package cli

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
)

// storeDump is every column of every table of the default SQLite store, as
// text.
func storeDump(t *testing.T, dir string) string {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "simplechange.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var all strings.Builder
	for _, tb := range sqliteTables(t, db) {
		dumpTable(t, db, tb, &all)
	}
	return all.String()
}

// countWhere counts the rows of a table of the default store that match a
// condition.
func countWhere(t *testing.T, dir, query string) int {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(dir, "simplechange.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	var n int
	if err := db.QueryRow(query).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// With --no-redact every planted secret is stored as logged, in rows and
// raw copies, each marked unredacted; the run warns and says so in its
// telemetry, and timeline raw says so. Reading the same input again with
// redaction on replaces every row and copy: the secrets and the markers
// are gone. Copy mode keeps every record whole, so every planted secret is in
// the store; TestNoRedactPointerReadsBackAsLogged covers pointer mode.
func TestNoRedactStoresSecretsVerbatim(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(pgstore.URLEnv, "")
	in, ids := secretShapeRecords(t, dir)
	state, tel := filepath.Join(dir, "state.jsonl"), filepath.Join(dir, "tel.jsonl")
	r := sc(t, append([]string{"timeline", "ingest", "--state", state, "--telemetry", tel, "--no-redact", "--raw", "copy"}, in...)...)
	if r.code != 0 {
		t.Fatalf("ingest: %s", r.stderr)
	}
	if !strings.Contains(r.stderr, "WARNING: redaction is off") {
		t.Errorf("no warning on stderr: %s", r.stderr)
	}
	if got := leaked(storeDump(t, dir)); len(got) != plantedSecrets {
		t.Errorf("the store holds %d of the %d secrets verbatim: %v", len(got), plantedSecrets, got)
	}
	// No fingerprint is computed, so no key file is created for one.
	if _, err := os.Stat(filepath.Join(dir, "fingerprint.key")); !os.IsNotExist(err) {
		t.Errorf("an unredacted run created the fingerprint key: %v", err)
	}
	if n := countWhere(t, dir, `SELECT count(*) FROM sc_raw_records WHERE unredacted = 0`); n != 0 {
		t.Errorf("%d raw copies not marked unredacted", n)
	}
	if n := countWhere(t, dir, `SELECT count(*) FROM sc_timeline_rows WHERE unredacted = 0`); n != 0 {
		t.Errorf("%d rows not marked unredacted", n)
	}
	if n := countWhere(t, dir, `SELECT count(*) FROM sc_raw_records`); n != len(ids) {
		t.Errorf("raw copies %d, want %d", n, len(ids))
	}
	b, err := os.ReadFile(tel)
	if err != nil || !strings.Contains(string(b), `"redaction":"off"`) {
		t.Errorf("telemetry lacks redaction off: %v\n%s", err, b)
	}
	// Nothing is hinted or replaced: no fingerprint, no redaction marker.
	if d := storeDump(t, dir); strings.Contains(d, `"fp:`) || strings.Contains(d, "simplechange_redacted") {
		t.Error("an unredacted store still holds a hint or a redaction marker")
	}
	for _, extra := range [][]string{nil, {"--json"}} {
		r := sc(t, append([]string{"timeline", "raw", "--state", state, "--telemetry", "off", "--event", ids[0]}, extra...)...)
		want := "UNREDACTED"
		if extra != nil {
			want = `"unredacted": true`
		}
		if r.code != 0 || !strings.Contains(r.stdout, want) || leaked(r.stdout) == nil {
			t.Errorf("timeline raw %v: %d %s %s", extra, r.code, r.stdout, r.stderr)
		}
	}

	// Again with redaction on: every row and copy is replaced.
	r = sc(t, append([]string{"timeline", "ingest", "--state", state, "--telemetry", tel, "--raw", "copy"}, in...)...)
	if r.code != 0 || strings.Contains(r.stderr, "WARNING") {
		t.Fatalf("redacted re-ingest: %d %s", r.code, r.stderr)
	}
	if l := leaked(storeDump(t, dir)); l != nil {
		t.Errorf("after a redacted re-read the store still holds %v", l)
	}
	if n := countWhere(t, dir, `SELECT (SELECT count(*) FROM sc_raw_records WHERE unredacted = 1) + (SELECT count(*) FROM sc_timeline_rows WHERE unredacted = 1)`); n != 0 {
		t.Errorf("%d rows or copies still marked unredacted", n)
	}
	for _, extra := range [][]string{nil, {"--json"}} {
		r := sc(t, append([]string{"timeline", "raw", "--state", state, "--telemetry", "off", "--event", ids[0]}, extra...)...)
		if r.code != 0 || strings.Contains(strings.ToLower(r.stdout), "unredacted") {
			t.Errorf("timeline raw %v after a redacted re-read: %d %s", extra, r.code, r.stdout)
		}
	}
}

// redaction.disabled in the config file does what --no-redact does.
func TestNoRedactConfigKey(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(pgstore.URLEnv, "")
	in, _ := secretShapeRecords(t, dir)
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"redaction": {"disabled": true}, "raw_records": {"mode": "copy"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	r := sc(t, append([]string{"timeline", "ingest", "--state", filepath.Join(dir, "state.jsonl"), "--telemetry", "off", "--config", cfg}, in...)...)
	if r.code != 0 || !strings.Contains(r.stderr, "WARNING: redaction is off") {
		t.Fatalf("ingest: %d %s", r.code, r.stderr)
	}
	if got := leaked(storeDump(t, dir)); len(got) != plantedSecrets {
		t.Errorf("the store holds %d of the %d secrets verbatim", len(got), plantedSecrets)
	}
	if err := os.WriteFile(cfg, []byte(`{"redaction": {"disabled": "yes"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, append([]string{"timeline", "ingest", "--state", filepath.Join(dir, "state.jsonl"), "--telemetry", "off", "--config", cfg}, in...)...); r.code == 0 {
		t.Error("a non-boolean redaction.disabled was accepted")
	}
}

// Pipe-mode backfill writes records as read, so --no-redact there is a
// usage error, before any AWS call.
func TestNoRedactPipeModeBackfill(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	r := sc(t, "backfill", "--role-arn", "arn:aws:iam::111111111111:role/example", "--external-id", "example",
		"--account", "111111111111", "--telemetry", "off", "--state", filepath.Join(t.TempDir(), "state.jsonl"), "--no-redact")
	if r.code != 2 || !strings.Contains(r.stderr, "--no-redact applies to store mode") {
		t.Errorf("pipe mode --no-redact: %d %s", r.code, r.stderr)
	}
}

// In pointer mode an unredacted run keeps an unredacted summary, and
// opening the record reads the full one back from its log file as logged
// too: the access key's secret, which only the response holds, shows.
func TestNoRedactPointerReadsBackAsLogged(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(pgstore.URLEnv, "")
	in, ids := secretShapeRecords(t, dir)
	state := filepath.Join(dir, "state.jsonl")
	if r := sc(t, append([]string{"timeline", "ingest", "--state", state, "--telemetry", "off", "--no-redact"}, in...)...); r.code != 0 {
		t.Fatalf("ingest: %s", r.stderr)
	}
	if n := countWhere(t, dir, `SELECT count(*) FROM sc_raw_records WHERE summary = 0 OR unredacted = 0`); n != 0 {
		t.Errorf("%d stored records are not unredacted summaries", n)
	}
	const event, secret = 7, 9 // iam CreateAccessKey: the secret is in responseElements
	if strings.Contains(storeDump(t, dir), plantedSecret(secret)) {
		t.Fatal("the summary kept the response; the test no longer covers the read-back")
	}
	r := sc(t, "timeline", "raw", "--state", state, "--telemetry", "off", "--event", ids[event], "--json")
	if r.code != 0 || !strings.Contains(r.stdout, `"unredacted": true`) || !strings.Contains(r.stdout, `"summary": false`) ||
		!strings.Contains(r.stdout, plantedSecret(secret)) {
		t.Errorf("timeline raw: %d %s %s", r.code, r.stdout, r.stderr)
	}
}
