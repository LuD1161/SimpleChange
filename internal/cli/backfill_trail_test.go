package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/awsenvtest"
	"github.com/LuD1161/SimpleChange/internal/awsstub"
	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/secret"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

const (
	trailRole       = "arn:aws:iam::111111111111:role/SimpleChangeReadOnly"
	trailExternalID = "stub-external-id-trail"
	trailAssumedKey = "ASIASTUBASSUMEDTRL01"
	trailBucket     = "example-org-trail-logs"
)

// trailStub starts the shared AWS stub with the SDK's environment pointed at
// it (no shared config, no instance metadata, a synthetic caller), holding
// one LookupEvents record and, unless the test changes it, an organization
// trail homed in us-east-1 whose bucket is in eu-west-1 and holds one file.
func trailStub(t *testing.T) *awsstub.Server {
	t.Helper()
	stub := awsstub.New()
	stub.AssumedKey = trailAssumedKey
	stub.ExternalID = trailExternalID
	stub.Add(awsstub.Synthetic("lookup-0001", "us-east-1", "PutObject", time.Now().Add(-time.Hour)))
	srv := httptest.NewServer(stub)
	t.Cleanup(srv.Close)

	awsenvtest.Isolate(t) // nothing from the developer's own AWS environment
	dir := t.TempDir()
	for k, v := range map[string]string{
		"AWS_ENDPOINT_URL":            srv.URL,
		"AWS_REGION":                  "us-east-1",
		"AWS_ACCESS_KEY_ID":           "AKIASTUBCALLERTRL001",
		"AWS_SECRET_ACCESS_KEY":       "stub-caller-secret",
		"AWS_SESSION_TOKEN":           "",
		"AWS_PROFILE":                 "",
		"AWS_CONFIG_FILE":             filepath.Join(dir, "none"),
		"AWS_SHARED_CREDENTIALS_FILE": filepath.Join(dir, "none"),
		"AWS_EC2_METADATA_DISABLED":   "true",
		pgstore.URLEnv:                "",
	} {
		t.Setenv(k, v)
	}
	return stub
}

// putTrailFile stores a gzipped log file with records ids for account and
// region at t, under prefix/AWSLogs/o-exampleorg1/.
func putTrailFile(t *testing.T, stub *awsstub.Server, bucketRegion, prefix, account, region string, at time.Time, ids ...string) {
	t.Helper()
	recs := make([]string, len(ids))
	for i, id := range ids {
		recs[i] = fmt.Sprintf(`{"eventVersion":"1.08","eventID":%q,"eventTime":%q,"eventSource":"s3.amazonaws.com","eventName":"PutBucketPolicy","awsRegion":%q,"recipientAccountId":%q,"readOnly":false}`,
			id, at.UTC().Format(time.RFC3339), region, account)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = fmt.Fprintf(zw, `{"Records":[%s]}`, strings.Join(recs, ","))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	key := fmt.Sprintf("%s/AWSLogs/o-exampleorg1/%s/CloudTrail/%s/%s/%s_CloudTrail_%s_%s_abcd.json.gz",
		prefix, account, region, at.UTC().Format("2006/01/02"), account, region, at.UTC().Format("20060102T1504Z"))
	stub.PutObject(trailBucket, bucketRegion, key, buf.Bytes())
}

func addOrgTrail(stub *awsstub.Server) {
	stub.AddTrail(awsstub.Trail{Name: "org-trail", ARN: "arn:aws:cloudtrail:us-east-1:111111111111:trail/org-trail",
		Bucket: trailBucket, Prefix: "org", HomeRegion: "us-east-1", Organization: true, MultiRegion: true})
}

func backfillArgs(tel string, extra ...string) []string {
	return append([]string{"backfill", "--telemetry", tel, "--tps", "1000", "--days", "2",
		"--role-arn", trailRole, "--external-id", trailExternalID, "--account", "111111111111", "--out", "-"}, extra...)
}

// TestBackfillReadsTheOrgTrailFromS3 runs `backfill` with the real AWS SDK
// clients against the stub: it discovers the organization trail, is
// redirected to the bucket's own region, and reads every member account's
// files, all with one assumed-role session and no LookupEvents call.
func TestBackfillReadsTheOrgTrailFromS3(t *testing.T) {
	stub := trailStub(t)
	addOrgTrail(stub)
	now := time.Now()
	putTrailFile(t, stub, "eu-west-1", "org", "111111111111", "us-east-1", now.Add(-time.Hour), "trail-a-1", "trail-a-2")
	putTrailFile(t, stub, "eu-west-1", "org", "222222222222", "eu-west-1", now.Add(-2*time.Hour), "trail-b-1")

	tel := filepath.Join(t.TempDir(), "tel.jsonl")
	r := sc(t, backfillArgs(tel)...)
	if r.code != 0 {
		t.Fatalf("code = %d; stderr %q", r.code, r.stderr)
	}
	for _, id := range []string{"trail-a-1", "trail-a-2", "trail-b-1"} {
		if !strings.Contains(r.stdout, `"eventID":"`+id+`"`) {
			t.Fatalf("stdout missing %s:\n%s", id, r.stdout)
		}
	}
	if strings.Contains(r.stdout, "lookup-0001") || len(stub.Calls()) != 0 {
		t.Fatalf("LookupEvents was called (%d calls) although the trail was readable", len(stub.Calls()))
	}
	if n := len(stub.Assumes()); n != 1 {
		t.Fatalf("AssumeRole requests = %d, want one session shared by every client", n)
	}
	calls := stub.S3Calls()
	if len(calls) == 0 || calls[0].Region != "us-east-1" || calls[0].Status != 301 {
		t.Fatalf("first S3 call = %+v, want one to the trail's home region, redirected", calls)
	}
	for _, c := range calls[1:] {
		if c.Region != "eu-west-1" || c.AccessKey != trailAssumedKey || c.Status != 200 {
			t.Fatalf("S3 call %+v: want each after the redirect in eu-west-1, signed with the assumed key, answered", c)
		}
	}
	if !strings.Contains(r.stderr, "s3://"+trailBucket+"/org") {
		t.Fatalf("stderr does not say which bucket is read: %q", r.stderr)
	}
	bf := readSummaries(t, tel)[0].Store["backfill"].(map[string]any)
	if bf["source"] != "trail" || bf["events"] != float64(3) || bf["objects_read"] != float64(2) || bf["trail_region"] != "eu-west-1" {
		t.Fatalf("backfill telemetry = %v", bf)
	}
	if src := readSummaries(t, tel)[0].Sources["trail"]; src["records"] != 3 || src["batches"] < 2 {
		t.Fatalf("sources.trail = %v", src)
	}
	if tr, _ := bf["trail"].(map[string]any); tr["bucket"] != trailBucket || tr["organization"] != true {
		t.Fatalf("telemetry trail = %v", bf["trail"])
	}
}

// TestBackfillFallsBackToLookupEvents covers --source auto when the trail
// cannot be used: none delivers to S3, its bucket is denied, or it holds no
// file in the window. Each run reads LookupEvents and records why.
func TestBackfillFallsBackToLookupEvents(t *testing.T) {
	for name, tc := range map[string]struct {
		setup  func(*awsstub.Server)
		reason string
	}{
		"no trail": {func(*awsstub.Server) {}, "no trail delivers to S3"},
		"denied": {func(s *awsstub.Server) {
			addOrgTrail(s)
			s.DenyBucket(trailBucket, "us-east-1")
		}, "not readable"},
		"empty": {func(s *awsstub.Server) {
			addOrgTrail(s)
			putTrailFile(t, s, "us-east-1", "org", "111111111111", "us-east-1", time.Now().AddDate(0, 0, -5), "too-old")
		}, "no log files in the window"},
	} {
		t.Run(name, func(t *testing.T) {
			stub := trailStub(t)
			tc.setup(stub)
			tel := filepath.Join(t.TempDir(), "tel.jsonl")
			r := sc(t, backfillArgs(tel)...)
			if r.code != 0 {
				t.Fatalf("code = %d; stderr %q", r.code, r.stderr)
			}
			if !strings.Contains(r.stdout, `"eventID":"lookup-0001"`) || strings.Contains(r.stdout, "too-old") {
				t.Fatalf("stdout = %q, want the LookupEvents record only", r.stdout)
			}
			if !strings.Contains(r.stderr, "reading LookupEvents instead") {
				t.Fatalf("stderr does not explain the fallback: %q", r.stderr)
			}
			bf := readSummaries(t, tel)[0].Store["backfill"].(map[string]any)
			if reason, _ := bf["fallback_reason"].(string); bf["source"] != "lookup" || !strings.Contains(reason, tc.reason) {
				t.Fatalf("telemetry source %v reason %q, want lookup and %q", bf["source"], reason, tc.reason)
			}
		})
	}
}

func TestBackfillSourceTrailFailsWithoutReadableTrail(t *testing.T) {
	stub := trailStub(t)
	addOrgTrail(stub)
	stub.DenyBucket(trailBucket, "us-east-1")
	r := sc(t, backfillArgs("off", "--source", "trail")...)
	if r.code == 0 || !strings.Contains(r.stderr, "--source trail") || !strings.Contains(r.stderr, "AccessDenied") {
		t.Fatalf("code %d stderr %q, want a failure naming the denied bucket", r.code, r.stderr)
	}
	if len(stub.Calls()) != 0 {
		t.Fatal("--source trail fell back to LookupEvents")
	}
}

// TestBackfillTrailBucketSkipsDiscovery names the bucket: no DescribeTrails
// trail is needed, and --source lookup ignores the trail entirely.
func TestBackfillTrailBucketSkipsDiscovery(t *testing.T) {
	stub := trailStub(t)
	putTrailFile(t, stub, "us-west-2", "custom", "111111111111", "us-west-2", time.Now().Add(-time.Hour), "named-1")
	r := sc(t, backfillArgs("off", "--trail-bucket", trailBucket, "--trail-prefix", "custom/", "--trail-region", "us-west-2")...)
	if r.code != 0 || !strings.Contains(r.stdout, "named-1") {
		t.Fatalf("code %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
	}
	if c := stub.S3Calls(); c[0].Region != "us-west-2" {
		t.Fatalf("first S3 call in %s, want the --trail-region", c[0].Region)
	}

	r = sc(t, backfillArgs("off", "--source", "lookup")...)
	if r.code != 0 || !strings.Contains(r.stdout, "lookup-0001") || strings.Contains(r.stdout, "named-1") {
		t.Fatalf("--source lookup: code %d stdout %q", r.code, r.stdout)
	}
}

func TestBackfillSourceFlagErrors(t *testing.T) {
	for _, args := range [][]string{
		{"--source", "s3"},
		{"--source", "lookup", "--trail-bucket", trailBucket},
		{"--trail-prefix", "custom/"},
		{"--trail-rescan", "0s"},
		{"--trail-accounts", "12345"},
		{"--trail-regions", "useast1"},
		{"--source", "lookup", "--trail-accounts", "111111111111"},
		{"--trail-accounts", ","},
		{"--trail-accounts", ""},
		{"--trail-regions", "us-east-1,,eu-west-1"},
	} {
		r := sc(t, backfillArgs("off", args...)...)
		if r.code != 2 {
			t.Fatalf("%v: code %d, want a usage error; stderr %q", args, r.code, r.stderr)
		}
	}
}

// TestBackfillTrailStoreModePostgres reads an organization trail's file into
// Postgres: the change lands, the stream's cursor saves the file's key marked
// done, coverage is claimed, and a rerun skips the stream.
func TestBackfillTrailStoreModePostgres(t *testing.T) {
	dbURL := migratedDB(t) // skips when no test database is configured
	stub := trailStub(t)
	t.Setenv(pgstore.URLEnv, dbURL)
	t.Setenv(secret.EnvKey, "0123456789abcdef0123456789abcdef")
	rec, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "cloudtrail", "iam_user_key_create_user.json"))
	if err != nil {
		t.Fatal(err)
	}
	addOrgTrail(stub)
	at := time.Now().Add(-time.Hour).UTC()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = fmt.Fprintf(zw, `{"Records":[%s]}`, bytes.TrimSpace(rec))
	_ = zw.Close()
	key := "org/AWSLogs/o-exampleorg1/111111111111/CloudTrail/us-east-1/" + at.Format("2006/01/02") +
		"/111111111111_CloudTrail_us-east-1_" + at.Format("20060102T1504Z") + "_abcd.json.gz"
	stub.PutObject(trailBucket, "us-east-1", key, buf.Bytes())

	tel := filepath.Join(t.TempDir(), "tel.jsonl")
	args := []string{"backfill", "--telemetry", tel, "--days", "2", "--role-arn", trailRole, "--external-id", trailExternalID, "--account", "111111111111"}
	if r := sc(t, args...); r.code != 0 || !strings.Contains(r.stderr, "re-reads the last 1h0m0s") || !strings.Contains(r.stderr, "--trail-rescan") {
		t.Fatalf("backfill code = %d; stderr %q, want the rescan window and how to change it", r.code, r.stderr)
	}
	if bf := readSummaries(t, tel)[0].Store["backfill"].(map[string]any); bf["source"] != "trail" || bf["events"] != float64(1) ||
		bf["trail_rescan_seconds"] != float64(3600) {
		t.Fatalf("backfill telemetry = %v", bf)
	}

	ctx := context.Background()
	d, err := pgstore.Open(ctx, dbURL, pgstore.Options{})
	if err != nil {
		t.Fatal(pgstore.RedactURL(err.Error()))
	}
	defer d.Close()
	rows, err := d.EntityRows(ctx, "local", "arn:aws:iam::111111111111:user/temp-dd28cb")
	if err != nil || len(rows) != 1 {
		t.Fatalf("EntityRows = %d rows, %v; want 1", len(rows), err)
	}
	scope, _ := pgstore.Scope("111111111111", "us-east-1", "trail")
	cur, ok, err := d.GetCursor(ctx, "local", timeline.SourceCloudTrail, scope)
	if err != nil || !ok || !strings.Contains(cur.Cursor, `"done":true`) || !strings.Contains(cur.Cursor, key) {
		t.Fatalf("trail cursor = %+v ok=%v err=%v; want done with the file's key", cur, ok, err)
	}
	if cov, err := d.Coverage(ctx, "local"); err != nil || len(cov) == 0 {
		t.Fatalf("coverage = %d intervals, %v; want at least one", len(cov), err)
	}

	tel2 := filepath.Join(t.TempDir(), "tel2.jsonl")
	args[2] = tel2
	if r := sc(t, args...); r.code != 0 {
		t.Fatalf("rerun code = %d; stderr %q", r.code, r.stderr)
	}
	// The rerun finds no new file; it rereads the newest one (the overlap
	// below the saved position), which leaves the timeline as it was.
	bf2 := readSummaries(t, tel2)[0].Store["backfill"].(map[string]any)
	if bf2["streams_skipped"] != float64(1) || bf2["objects_since_last_run"] != float64(0) || bf2["objects_overlap_reread"] != float64(1) {
		t.Fatalf("rerun: skipped %v streams, %v new files, %v reread; want 1, 0, 1",
			bf2["streams_skipped"], bf2["objects_since_last_run"], bf2["objects_overlap_reread"])
	}
	if rows, err := d.EntityRows(ctx, "local", "arn:aws:iam::111111111111:user/temp-dd28cb"); err != nil || len(rows) != 1 {
		t.Fatalf("after the rerun EntityRows = %d rows, %v; want still 1", len(rows), err)
	}
}

// TestBackfillOrgTrailOneAccount backfills one account and region from an
// organization trail: the planned scope is printed before any file is read,
// no S3 call touches another account's or region's files, and a filter
// entry the bucket lacks is warned about.
func TestBackfillOrgTrailOneAccount(t *testing.T) {
	stub := trailStub(t)
	addOrgTrail(stub)
	now := time.Now()
	putTrailFile(t, stub, "us-east-1", "org", "111111111111", "us-east-1", now.Add(-time.Hour), "keep-1")
	putTrailFile(t, stub, "us-east-1", "org", "111111111111", "eu-west-1", now.Add(-time.Hour), "other-region-1")
	putTrailFile(t, stub, "us-east-1", "org", "222222222222", "us-east-1", now.Add(-time.Hour), "other-account-1")

	tel := filepath.Join(t.TempDir(), "tel.jsonl")
	r := sc(t, backfillArgs(tel, "--trail-accounts", "111111111111,333333333333", "--trail-regions", "us-east-1")...)
	if r.code != 0 {
		t.Fatalf("code = %d; stderr %q", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, `"keep-1"`) || strings.Contains(r.stdout, "other-region-1") || strings.Contains(r.stdout, "other-account-1") {
		t.Fatalf("stdout = %q, want only the selected stream's record", r.stdout)
	}
	for _, c := range stub.S3Calls() {
		if strings.Contains(c.Key, "222222222222") || strings.Contains(c.Key, "/eu-west-1/") {
			t.Fatalf("S3 call %+v touches an excluded account or region", c)
		}
	}
	for _, want := range []string{
		"planned scope: 1 of 2 accounts (111111111111), 1 of 2 regions (us-east-1): 1 account-region streams to read, 1 left out by --trail-regions",
		"warning: the bucket has no log files for --trail-accounts 333333333333",
	} {
		if !strings.Contains(r.stderr, want) {
			t.Fatalf("stderr %q\nmissing %q", r.stderr, want)
		}
	}
	if i, j := strings.Index(r.stderr, "planned scope"), strings.Index(r.stderr, "reading the trail's log files"); i < j {
		t.Fatalf("the scope is printed before the source line, want after it: %q", r.stderr)
	}
	bf := readSummaries(t, tel)[0].Store["backfill"].(map[string]any)
	if bf["streams_selected"] != float64(1) || bf["streams_excluded"] != float64(1) || bf["accounts_excluded"] != float64(1) || bf["events"] != float64(1) {
		t.Fatalf("backfill telemetry = %v", bf)
	}
}

// TestBackfillTrailFiltersNeverFallBack: a filter that selects nothing, or
// a run that would fall back to LookupEvents, fails instead of reading a
// scope other than the one the filters ask for.
func TestBackfillTrailFiltersNeverFallBack(t *testing.T) {
	stub := trailStub(t)
	addOrgTrail(stub)
	putTrailFile(t, stub, "us-east-1", "org", "111111111111", "us-east-1", time.Now().Add(-time.Hour), "keep-1")
	r := sc(t, backfillArgs("off", "--trail-regions", "ap-south-1")...)
	if r.code == 0 || !strings.Contains(r.stderr, "select no stream") || !strings.Contains(r.stderr, "planned scope") ||
		strings.Contains(r.stdout, "lookup-0001") || len(stub.Calls()) != 0 {
		t.Fatalf("code %d, LookupEvents calls %d; stderr %q", r.code, len(stub.Calls()), r.stderr)
	}

	// The selected stream has no file inside the window: the run fails and
	// still says what the filters found.
	putTrailFile(t, stub, "us-east-1", "org", "222222222222", "us-east-1", time.Now().AddDate(0, 0, -10), "too-old-1")
	r = sc(t, backfillArgs("off", "--trail-accounts", "222222222222")...)
	if r.code == 0 || !strings.Contains(r.stderr, "planned scope: 1 of 2 accounts (222222222222)") ||
		!strings.Contains(r.stderr, "no log files in the window") || len(stub.Calls()) != 0 {
		t.Fatalf("code %d, LookupEvents calls %d; stderr %q", r.code, len(stub.Calls()), r.stderr)
	}

	empty := trailStub(t) // no trail at all
	r = sc(t, backfillArgs("off", "--trail-accounts", "111111111111")...)
	if r.code == 0 || !strings.Contains(r.stderr, "apply to a trail read") || len(empty.Calls()) != 0 {
		t.Fatalf("code %d, LookupEvents calls %d; stderr %q", r.code, len(empty.Calls()), r.stderr)
	}
}
