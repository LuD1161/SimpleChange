package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
)

// s3Record is a synthetic CloudTrail record of one S3 bucket call.
func s3Record(id, name, at string) map[string]any {
	return map[string]any{
		"eventVersion": "1.11", "eventID": id, "eventName": name, "eventSource": "s3.amazonaws.com", "eventTime": at,
		"eventType": "AwsApiCall", "eventCategory": "Management", "managementEvent": true, "readOnly": false,
		"awsRegion": "us-east-1", "recipientAccountId": "111111111111", "sourceIPAddress": "192.0.2.10", "userAgent": "aws-cli/2.0",
		"requestParameters": map[string]any{"bucketName": "example-retention-bucket", "Host": "example-retention-bucket.s3.amazonaws.com"},
		"userIdentity": map[string]any{"type": "IAMUser", "accountId": "111111111111", "arn": "arn:aws:iam::111111111111:user/example-user",
			"principalId": "AIDAEXAMPLE", "userName": "example-user", "accessKeyId": "AKIAEXAMPLE"},
	}
}

// retentionInput writes a bucket created in June, changed in October, and
// two STS sessions (June and August), all of 2026.
func retentionInput(t *testing.T, dir string) string {
	t.Helper()
	recs := []map[string]any{
		s3Record("00000000-0000-4000-8000-000000000001", "CreateBucket", "2026-06-10T10:00:00Z"),
		s3Record("00000000-0000-4000-8000-000000000002", "PutBucketVersioning", "2026-10-02T10:00:00Z"),
	}
	raw, err := os.ReadFile("../../fixtures/cloudtrail/gha_oidc_assume_role.json")
	if err != nil {
		t.Fatal(err)
	}
	for i, at := range []string{"2026-06-11T00:00:00Z", "2026-08-15T00:00:00Z"} {
		var r map[string]any
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		r["eventTime"], r["eventID"] = at, "00000000-0000-4000-8000-00000000010"+string(rune('0'+i))
		if creds, ok := r["responseElements"].(map[string]any)["credentials"].(map[string]any); ok {
			creds["accessKeyId"] = "ASIAEXAMPLERET" + string(rune('A'+i))
		}
		recs = append(recs, r)
	}
	var b strings.Builder
	for _, r := range recs {
		line, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	path := filepath.Join(dir, "events.jsonl")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Retention, end to end on one backend: the dry run changes nothing, --yes
// drops the old months, and a bucket created in a dropped month then
// reads as existing before the log, never as created on a later date.
func pruneEndToEnd(t *testing.T, dir string) (dry, yes string) {
	t.Helper()
	state := filepath.Join(dir, "timeline.jsonl")
	tel := filepath.Join(dir, "tel.jsonl")
	in := retentionInput(t, dir)
	if r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", "off", "--in", in,
		"--window-from", "2026-06-01T00:00:00Z", "--window-to", "2026-10-31T00:00:00Z"); r.code != 0 {
		t.Fatalf("ingest: %s", r.stderr)
	}
	show := func() string {
		t.Helper()
		r := sc(t, "timeline", "show", "--state", state, "--telemetry", "off", "--entity", "arn:aws:s3:::example-retention-bucket")
		if r.code != 0 {
			t.Fatalf("show: %s", r.stderr)
		}
		return r.stdout
	}
	before := show()
	if !strings.Contains(before, "created 2026-06-10T10:00:00Z") || !strings.Contains(before, "coverage from 2026-06-01") {
		t.Fatalf("before prune:\n%s", before)
	}
	// fixedNow is 2026-11-02: two months keep rows from 2026-09-01 and
	// sessions from 2026-08-01.
	r := sc(t, "db", "prune", "--state", state, "--telemetry", tel, "--months", "2")
	if r.code != 0 {
		t.Fatalf("dry run: %s", r.stderr)
	}
	dry = r.stdout
	if show() != before {
		t.Error("the dry run changed the timeline")
	}
	r = sc(t, "db", "prune", "--state", state, "--telemetry", tel, "--months", "2", "--yes")
	if r.code != 0 {
		t.Fatalf("prune: %s", r.stderr)
	}
	yes = r.stdout
	after := show()
	if strings.Contains(after, "created") || !strings.Contains(after, "existed before 2026-10-02T10:00:00Z, no earlier history") ||
		!strings.Contains(after, "coverage from 2026-09-01T00:00:00Z") {
		t.Errorf("after prune the bucket reads:\n%s", after)
	}
	s := readSummaries(t, tel)
	if len(s) != 2 || s[0].Prune["applied"] != 0 || s[1].Prune["applied"] != 1 || s[1].Prune["rows_removed"] != 1 ||
		s[1].Prune["sessions_removed"] != 1 || s[1].Prune["raw_records_removed"] != 1 || s[1].Prune["coverage_cut"] != 1 || s[1].Prune["retention_months"] != 2 || s[1].Run.Command != "db prune" {
		t.Errorf("telemetry %+v", s)
	}
	// The dropped month's raw record went with its row; the kept one stays.
	for id, want := range map[string]int{"00000000-0000-4000-8000-000000000001": 1, "00000000-0000-4000-8000-000000000002": 0} {
		if r := sc(t, "timeline", "raw", "--state", state, "--telemetry", "off", "--event", id); r.code != want {
			t.Errorf("timeline raw %s after prune: code %d, want %d", id, r.code, want)
		}
	}
	r = sc(t, "db", "prune", "--state", state, "--telemetry", "off", "--months", "2", "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "no month is older than the window") {
		t.Errorf("second prune: %s%s", r.stdout, r.stderr)
	}
	return dry, yes
}

func TestPruneJSONL(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	dry, yes := pruneEndToEnd(t, t.TempDir())
	for _, want := range []string{
		"retention: 2 months; rows kept from 2026-09-01, sessions from 2026-08-01",
		"would drop timeline rows of 2026-06 (1 rows)", "would drop sessions of 2026-06 (1 sessions)",
		"coverage: 1 intervals -> 1 (merged 0, cut at the window start 1, dropped 0)", "dry run: nothing changed",
		"would drop 1 raw CloudTrail records of those rows",
	} {
		if !strings.Contains(dry, want) {
			t.Errorf("dry run lacks %q:\n%s", want, dry)
		}
	}
	if !strings.Contains(yes, "dropped timeline rows of 2026-06 (1 rows)") || strings.Contains(yes, "dry run") {
		t.Errorf("--yes:\n%s", yes)
	}
}

// A JSONL snapshot is pruned in place: the dry run changes nothing, --yes
// rewrites it under the state lock, and a second prune finds nothing left.
func TestPruneJSONLSnapshot(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	dir := t.TempDir()
	state := filepath.Join(dir, "timeline.jsonl")
	tel := filepath.Join(dir, "tel.jsonl")
	in := retentionInput(t, dir)
	if r := sc(t, "timeline", "ingest", "--db", "jsonl", "--state", state, "--telemetry", "off", "--in", in,
		"--window-from", "2026-06-01T00:00:00Z", "--window-to", "2026-10-31T00:00:00Z"); r.code != 0 {
		t.Fatalf("ingest: %s%s", r.stdout, r.stderr)
	}
	r := sc(t, "db", "prune", "--db", "jsonl", "--state", state, "--telemetry", tel, "--months", "2")
	if r.code != 0 || !strings.Contains(r.stdout, "would drop timeline rows of 2026-06 (1 rows)") {
		t.Fatalf("dry run: code %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if s := readSummaries(t, tel)[0]; s.Prune["applied"] != 0 || s.Prune["rows_removed"] != 1 {
		t.Errorf("dry telemetry %+v", s.Prune)
	}
	r = sc(t, "db", "prune", "--db", "jsonl", "--state", state, "--telemetry", tel, "--months", "2", "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "dropped timeline rows of 2026-06 (1 rows)") {
		t.Fatalf("prune: code %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if s := readSummaries(t, tel)[1]; s.Prune["applied"] != 1 || s.Prune["rows_removed"] != 1 {
		t.Errorf("prune telemetry %+v", s.Prune)
	}
	r = sc(t, "db", "prune", "--db", "jsonl", "--state", state, "--telemetry", "off", "--months", "2", "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "no month is older than the window") {
		t.Errorf("second prune: code %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

// The same on Postgres, as the migrate role (the test server's admin);
// the output is the JSONL one, plus the empty months sc_ensure_month made.
func TestPrunePostgres(t *testing.T) {
	migratedDB(t)
	dry, yes := pruneEndToEnd(t, t.TempDir())
	for _, want := range []string{"would drop timeline rows of 2026-06 (1 rows)", "would drop sessions of 2026-06 (1 sessions)", "dry run: nothing changed"} {
		if !strings.Contains(dry, want) {
			t.Errorf("dry run lacks %q:\n%s", want, dry)
		}
	}
	if !strings.Contains(yes, "dropped timeline rows of 2026-06 (1 rows)") {
		t.Errorf("--yes:\n%s", yes)
	}
}

func TestPruneOffAndBadFlags(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfg, []byte(`{"retention":{"months":0}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	tel := filepath.Join(dir, "tel.jsonl")
	r := sc(t, "db", "prune", "--config", cfg, "--state", filepath.Join(dir, "none.jsonl"), "--telemetry", tel, "--yes")
	if r.code != 0 || !strings.Contains(r.stdout, "retention is off") {
		t.Errorf("off: %d %s%s", r.code, r.stdout, r.stderr)
	}
	if s := readSummaries(t, tel)[0]; s.Prune["retention_months"] != 0 {
		t.Errorf("telemetry %+v", s.Prune)
	}
	if r := sc(t, "db", "prune", "--months", "5000", "--telemetry", "off"); r.code != 2 {
		t.Errorf("--months 5000: %d %s", r.code, r.stderr)
	}
	if err := os.WriteFile(cfg, []byte(`{"retention":{"months":-1}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "db", "prune", "--config", cfg, "--telemetry", "off"); r.code != 1 || !strings.Contains(r.stderr, "retention.months") {
		t.Errorf("bad config: %d %s", r.code, r.stderr)
	}
	// Default window on an empty snapshot: nothing to drop.
	r = sc(t, "db", "prune", "--db", "jsonl", "--state", filepath.Join(dir, "none.jsonl"), "--telemetry", "off")
	if r.code != 0 || !strings.Contains(r.stdout, "retention: 13 months; rows kept from 2025-10-01") {
		t.Errorf("default: %d %s%s", r.code, r.stdout, r.stderr)
	}
}
