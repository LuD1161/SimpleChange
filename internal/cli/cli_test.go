package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/view"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/golden")

var fixedNow = func() time.Time { return time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC) }

type result struct {
	code           int
	stdout, stderr string
}

func sc(t *testing.T, args ...string) result {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb, fixedNow)
	return result{code, out.String(), errb.String()}
}

// The default worker count follows GOMAXPROCS (a container's CPU limit on
// current Go) and keeps the cap of 8.
func TestDefaultIngestWorkersFollowsGOMAXPROCS(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(0))
	for _, tc := range []struct{ procs, want int }{{2, 2}, {5, 5}, {16, 8}} {
		runtime.GOMAXPROCS(tc.procs)
		if got := runtime.GOMAXPROCS(0); got != tc.procs {
			t.Fatalf("GOMAXPROCS(%d) reads back %d", tc.procs, got)
		}
		if got := defaultIngestWorkers(); got != tc.want {
			t.Errorf("GOMAXPROCS %d: %d workers, want %d", tc.procs, got, tc.want)
		}
	}
}

func fixtureInputs(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob("../../fixtures/cloudtrail/*.json")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(paths)
	var args []string
	for _, p := range paths {
		if !strings.HasSuffix(p, ".expected.json") {
			args = append(args, "--in", p)
		}
	}
	return args
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/cli -update to create it)", err)
	}
	if string(want) != got {
		t.Errorf("%s differs from the golden file; run go test ./internal/cli -update and review the diff\n--- got ---\n%s", name, got)
	}
}

// The golden end-to-end test: every fixture record through ingest, show and
// export, compared byte for byte with reviewed output.
func TestGoldenFixtures(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "state.jsonl")
	tel := filepath.Join(dir, "tel.jsonl")
	args := append([]string{"timeline", "ingest", "--state", state, "--telemetry", tel}, fixtureInputs(t)...)
	r := sc(t, args...)
	if r.code != 0 {
		t.Fatalf("ingest: %d %s", r.code, r.stderr)
	}
	// Ingesting the same records again changes nothing.
	if r2 := sc(t, args...); r2.code != 0 || !strings.Contains(r2.stderr, "0 rows written") {
		t.Errorf("re-ingest: %s", r2.stderr)
	}
	r = sc(t, "timeline", "export", "--state", state, "--telemetry", tel)
	if r.code != 0 {
		t.Fatalf("export: %d %s", r.code, r.stderr)
	}
	golden(t, "fixtures.pred.jsonl", r.stdout)
	for _, entity := range []string{
		"arn:aws:s3:::example-prod-scratch",
		"AKIAEXAMPLEJDAFGT2L4",           // the root user's access key: its own entity, root in related
		"arn:aws:iam::111111111111:root", // lists that key's row, marked related
		"arn:aws:cloudtrail:us-east-1:222222222222:trail/org-trail",
	} {
		r = sc(t, "timeline", "show", "--state", state, "--telemetry", tel, "--entity", entity)
		if r.code != 0 {
			t.Fatalf("show %s: %d %s", entity, r.code, r.stderr)
		}
		name := "show-" + strings.NewReplacer(":", "_", "/", "_").Replace(entity)
		golden(t, name+".txt", r.stdout)
		v := sc(t, "timeline", "show", "--state", state, "--telemetry", "off", "--entity", entity, "--verbose")
		if v.code != 0 {
			t.Fatalf("show --verbose %s: %d %s", entity, v.code, v.stderr)
		}
		golden(t, name+".verbose.txt", stableRules(t, v.stdout))
	}
	// Telemetry: one line per command, ingest counters as the fixtures dictate.
	b, err := os.ReadFile(tel)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 7 {
		t.Fatalf("%d telemetry lines, want 7", len(lines))
	}
	// The root user's show lists its key's row as related, and counts it.
	related := 0
	for _, l := range lines {
		var show struct {
			Read map[string]uint64 `json:"read"`
		}
		if err := json.Unmarshal([]byte(l), &show); err != nil {
			t.Fatal(err)
		}
		if n := show.Read["related_rows"]; n > 0 {
			related++
			if n != 1 || show.Read["rows"] != 0 {
				t.Errorf("root show telemetry %v", show.Read)
			}
		}
	}
	if related != 1 {
		t.Errorf("%d shows counted related rows, want 1 (the root user's)", related)
	}
	var first struct {
		Ingest map[string]uint64 `json:"ingest"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil {
		t.Fatal(err)
	}
	if first.Ingest["events_read"] != 24 || first.Ingest["events_unclassified"] != 0 {
		t.Errorf("ingest telemetry %v", first.Ingest)
	}
}

func TestShowModes(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "s.jsonl")
	in := filepath.Join(dir, "in.jsonl")
	recs := []string{
		`{"eventVersion":"1.10","eventID":"e1","eventTime":"2026-10-25T00:00:00Z","eventSource":"s3.amazonaws.com","eventName":"CreateBucket","awsRegion":"us-east-1","recipientAccountId":"111111111111","requestParameters":{"bucketName":"b"},"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_A_1/kwame@example.com","onBehalfOf":{"userId":"u-1","identityStoreArn":"arn:aws:identitystore::111111111111:identitystore/d-1"}}}`,
		`{"eventVersion":"1.10","eventID":"e2","eventTime":"2026-10-25T00:01:00Z","eventSource":"s3.amazonaws.com","eventName":"PutBucketPolicy","awsRegion":"us-east-1","recipientAccountId":"111111111111","requestParameters":{"bucketName":"b","bucketPolicy":{}},"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/support/hana@example.com"}}`,
		`{"eventVersion":"1.10","eventID":"e3","eventTime":"2026-10-25T00:01:00Z","eventSource":"s3.amazonaws.com","eventName":"PutBucketPolicy","awsRegion":"us-east-1","recipientAccountId":"111111111111","requestParameters":{"bucketName":"b","bucketPolicy":{}},"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/u"}}`,
		`{"eventVersion":"1.10","eventID":"e4","eventTime":"2026-10-25T00:02:00Z","eventSource":"s3.amazonaws.com","eventName":"DeleteBucket","awsRegion":"us-east-1","recipientAccountId":"111111111111","requestParameters":{"bucketName":"b"},"userIdentity":{"type":"Root","arn":"arn:aws:iam::111111111111:root"}}`,
		`{"eventVersion":"1.10","eventID":"e5","eventTime":"2026-10-25T00:03:00Z","eventSource":"s3.amazonaws.com","eventName":"PutBucketAcl","errorCode":"NoSuchBucket","awsRegion":"us-east-1","recipientAccountId":"111111111111","requestParameters":{"bucketName":"b"},"userIdentity":{"type":"Root","arn":"arn:aws:iam::111111111111:root"}}`,
		`{"eventVersion":"1.10","eventID":"e6","eventTime":"2026-10-25T00:04:00Z","eventSource":"s3.amazonaws.com","eventName":"PutBucketTagging","awsRegion":"us-east-1","recipientAccountId":"111111111111","requestParameters":{"bucketName":"b","Tagging":{}},"userIdentity":{"type":"AWSService","invokedBy":"config.amazonaws.com"}}`,
		`{"eventVersion":"1.10","eventID":"e7","eventTime":"2026-10-25T00:05:00Z","eventSource":"ec2.amazonaws.com","eventName":"ModifyInstanceAttribute","awsRegion":"us-east-1","recipientAccountId":"111111111111","requestParameters":{"instanceId":"i-1"},"userIdentity":{}}`,
	}
	if err := os.WriteFile(in, []byte(strings.Join(recs, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", "off", "--in", in, "--mode", "live", "--window-from", "2026-10-24T00:00:00Z", "--window-to", "2026-10-26T00:00:00Z"); r.code != 0 {
		t.Fatalf("ingest %s", r.stderr)
	}
	base := []string{"timeline", "show", "--state", state, "--telemetry", "-", "--entity", "arn:aws:s3:::b"}
	all := sc(t, append(base, "--all")...)
	for _, want := range []string{"2 lifetimes", "created 2026-10-25T00:00:00Z", "deleted 2026-10-25T00:02:00Z", "first seen", "person kwame@example.com, high", "unattributed: self_asserted_session_name", "order unknown", "FAILED NoSuchBucket", "outside any lifetime", "automation config.amazonaws.com, high", "root 111111111111, high", "unattributed: iam_user_no_owner", "coverage from 2026-10-24"} {
		if !strings.Contains(all.stdout, want) {
			t.Errorf("show --all lacks %q:\n%s", want, all.stdout)
		}
	}
	if !strings.Contains(all.stderr, `"schema":"simple-change.telemetry.v1"`) {
		t.Errorf("telemetry to stderr missing: %s", all.stderr)
	}
	cur := sc(t, base...)
	if strings.Contains(cur.stdout, "created 2026") || !strings.Contains(cur.stdout, "first seen") {
		t.Errorf("default view is not the current lifetime:\n%s", cur.stdout)
	}
	link := sc(t, append(base, "--at", "2026-10-25T00:01:00Z")...)
	if !strings.Contains(link.stdout, "created 2026-10-25T00:00:00Z") || strings.Contains(link.stdout, "first seen") {
		t.Errorf("--at did not pick the first lifetime:\n%s", link.stdout)
	}
	js := sc(t, append(base, "--json")...)
	var v map[string]any
	if err := json.Unmarshal([]byte(js.stdout), &v); err != nil || len(v["incarnations"].([]any)) != 1 {
		t.Errorf("--json: %v %s", err, js.stdout)
	}
	if r := sc(t, "timeline", "show", "--state", state, "--telemetry", "off", "--entity", "arn:aws:ec2:us-east-1:111111111111:instance/i-1"); !strings.Contains(r.stdout, "details not in the log") || !strings.Contains(r.stdout, "existed before") {
		t.Errorf("instance view:\n%s", r.stdout)
	}
	for _, bad := range [][]string{
		append(base, "--at", "yesterday"),
		append(base, "--at", "2026-01-01T00:00:00Z"),
		{"timeline", "show", "--state", state, "--telemetry", "off"},
		{"timeline", "show", "--state", state, "--telemetry", "off", "--entity", "arn:aws:s3:::nope"},
	} {
		if r := sc(t, bad...); r.code == 0 {
			t.Errorf("%v succeeded", bad)
		}
	}
	out := filepath.Join(dir, "sub", "pred.jsonl")
	if r := sc(t, "timeline", "export", "--state", state, "--telemetry", "off", "--out", out); r.code != 0 {
		t.Fatalf("export: %s", r.stderr)
	}
	b, _ := os.ReadFile(out)
	if n := strings.Count(string(b), "\n"); n != 6 { // e5 failed: no row
		t.Errorf("exported %d rows, want 6", n)
	}
	if !strings.Contains(string(b), `"entity_key":"person:`) {
		t.Errorf("identity-center actor not linked in export:\n%s", b)
	}
}

func TestUsageAndErrors(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "s.jsonl")
	if r := sc(t); r.code != 2 || !strings.Contains(r.stdout, "Usage") {
		t.Errorf("no args: %+v", r)
	}
	if r := sc(t, "help"); r.code != 0 {
		t.Errorf("help: %+v", r)
	}
	if r := sc(t, "version"); r.code != 0 || !strings.Contains(r.stdout, "rules aws.cloudtrail/v23+") {
		t.Errorf("version: %+v", r)
	}
	if r := sc(t, "timeline", "ingest", "-h"); r.code != 0 || !strings.Contains(r.stderr, "-window-from") {
		t.Errorf("-h: %+v", r)
	}
	bad := filepath.Join(dir, "bad.jsonl")
	_ = os.WriteFile(bad, []byte("not a snapshot\n"), 0o644)
	for _, args := range [][]string{
		{"nope"},
		{"timeline", "nope"},
		{"timeline", "ingest", "--bogus"},
		{"timeline", "ingest", "extra"},
		{"timeline", "ingest", "--state", state},
		{"timeline", "ingest", "--state", state, "--in", "x", "--mode", "sideways"},
		{"timeline", "ingest", "--state", state, "--in", "x", "--window-from", "soon"},
		{"timeline", "ingest", "--state", state, "--telemetry", "off", "--in", filepath.Join(dir, "missing.jsonl")},
		{"timeline", "ingest", "--db", "jsonl", "--state", bad, "--telemetry", "off", "--in", "x"},
		{"timeline", "export", "--db", "jsonl", "--state", bad, "--telemetry", "off"},
		{"timeline", "show", "--db", "jsonl", "--state", bad, "--telemetry", "off", "--entity", "x"},
		{"timeline", "export", "--state", state, "--telemetry", "off", "--out", filepath.Join(bad, "x")},
		{"timeline", "export", "--state", state, "--telemetry", "off", "--cpuprofile", filepath.Join(dir, "no", "such", "dir", "cpu")},
		// The platform role is registered by ARN; a bare name would match a role of that name in any account.
		{"timeline", "attribute", "--state", state, "--telemetry", "off", "--platform-role", "remediation-bot"},
	} {
		if r := sc(t, args...); r.code == 0 {
			t.Errorf("%v succeeded", args)
		}
	}
	prof := filepath.Join(dir, "cpu.prof")
	if r := sc(t, "timeline", "export", "--state", state, "--telemetry", "off", "--cpuprofile", prof); r.code != 0 {
		t.Errorf("cpuprofile: %+v", r)
	}
	if fi, err := os.Stat(prof); err != nil || fi.Size() == 0 {
		t.Errorf("no profile written: %v", err)
	}
	// A telemetry path that cannot be written warns but does not fail the command.
	if r := sc(t, "timeline", "export", "--state", state, "--telemetry", filepath.Join(bad, "t.jsonl")); r.code != 0 || !strings.Contains(r.stderr, "telemetry not written") {
		t.Errorf("unwritable telemetry: %+v", r)
	}
	// State that cannot be saved fails ingest.
	in := filepath.Join(dir, "in.jsonl")
	_ = os.WriteFile(in, nil, 0o644)
	if r := sc(t, "timeline", "ingest", "--state", filepath.Join(bad, "s"), "--telemetry", "off", "--in", in); r.code == 0 {
		t.Error("unsavable state accepted")
	}
	if Run(context.Background(), []string{"version"}, &bytes.Buffer{}, &bytes.Buffer{}) != 0 {
		t.Error("Run version failed")
	}
}

// A same-second replace (delete then create of one bucket name, ids sorting
// the create first) and two same-second writes of one path, end to end.
func TestShowSameSecondTies(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "s.jsonl")
	in := filepath.Join(dir, "in.jsonl")
	rec := func(id, ts, name, extra string) string {
		return `{"eventVersion":"1.10","eventID":"` + id + `","eventTime":"2026-10-25T00:0` + ts + `Z","eventSource":"s3.amazonaws.com","eventName":"` + name +
			`","awsRegion":"us-east-1","recipientAccountId":"111111111111","requestParameters":{"bucketName":"b"` + extra + `},"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/terraform"}}`
	}
	recs := []string{
		rec("c0", "0:00", "CreateBucket", ""),
		rec("a-create", "5:00", "CreateBucket", ""),
		rec("f-del", "5:00", "DeleteBucket", ""),
		rec("w1", "6:00", "PutBucketPolicy", `,"bucketPolicy":{}`),
		rec("w2", "6:00", "PutBucketPolicy", `,"bucketPolicy":{}`),
	}
	if err := os.WriteFile(in, []byte(strings.Join(recs, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", "off", "--in", in); r.code != 0 {
		t.Fatalf("ingest %s", r.stderr)
	}
	base := []string{"timeline", "show", "--state", state, "--telemetry", "off", "--entity", "arn:aws:s3:::b"}
	cur := sc(t, base...)
	for _, want := range []string{"created 2026-10-25T00:05:00Z", "order unknown", "2 changes in the same second (order unknown):", "bucketPolicy: one of none (not set at create) | {} -> {}"} {
		if !strings.Contains(cur.stdout, want) {
			t.Errorf("current lifetime lacks %q:\n%s", want, cur.stdout)
		}
	}
	if strings.Contains(cur.stdout, "deleted") {
		t.Errorf("the live bucket shows as deleted:\n%s", cur.stdout)
	}
	if r := sc(t, append(base, "--at", "2026-10-25T00:05:00Z")...); r.code == 0 {
		t.Errorf("--at alone on a second holding two lifetimes succeeded:\n%s", r.stdout)
	}
	old := sc(t, append(base, "--at", "2026-10-25T00:05:00Z", "--event", "f-del")...)
	if !strings.Contains(old.stdout, "created 2026-10-25T00:00:00Z") || !strings.Contains(old.stdout, "deleted 2026-10-25T00:05:00Z") {
		t.Errorf("--event f-del did not pick the first lifetime:\n%s", old.stdout)
	}
	out := filepath.Join(dir, "pred.jsonl")
	if r := sc(t, "timeline", "export", "--state", state, "--telemetry", "off", "--out", out); r.code != 0 {
		t.Fatalf("export: %s", r.stderr)
	}
	b, _ := os.ReadFile(out)
	if !strings.Contains(string(b), `"source_event_id":"w2"`) || strings.Contains(string(b), `"before_from":"w1"`) || strings.Contains(string(b), `"before_from":"w2"`) {
		t.Errorf("export names a single row as the before of a same-second write:\n%s", b)
	}
}

// A run that fails part-way still records what it read, and why it stopped;
// the failed input is not claimed as covered and the state is not saved.
func TestTelemetryOnError(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "s.jsonl")
	tel := filepath.Join(dir, "tel.jsonl")
	good := filepath.Join(dir, "good.jsonl")
	_ = os.WriteFile(good, []byte(`{"eventVersion":"1.10","eventID":"e1","eventTime":"2026-10-25T00:00:00Z","eventSource":"s3.amazonaws.com","eventName":"CreateBucket","awsRegion":"us-east-1","recipientAccountId":"111111111111","requestParameters":{"bucketName":"b"},"userIdentity":{"type":"Root","arn":"arn:aws:iam::111111111111:root"}}`+"\n"), 0o644)
	r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", tel, "--in", good, "--in", filepath.Join(dir, "missing.jsonl"))
	if r.code == 0 {
		t.Fatal("ingest of a missing file succeeded")
	}
	b, err := os.ReadFile(tel)
	if err != nil {
		t.Fatalf("no telemetry after a failed run: %v", err)
	}
	var s map[string]any
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	if s["error"] == nil || !strings.Contains(s["error"].(string), "missing.jsonl") || s["ingest"].(map[string]any)["rows_written"].(float64) != 1 {
		t.Errorf("telemetry after a failed run: %s", b)
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("state saved after a failed run: %v", err)
	}
}

// Concurrent ingests into one JSONL state file each read, change and write
// the whole snapshot. Without a lock, the last writer drops the others'
// rows. On the default store, the first ingests into a new state directory
// race to create and migrate the SQLite file; a lock beside it serializes
// that, or all but one would fail on the first migration.
func TestConcurrentIngestKeepsEveryRow(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	t.Run("jsonl", func(t *testing.T) { concurrentIngests(t, "--db", "jsonl") })
	t.Run("default", func(t *testing.T) { concurrentIngests(t) })
}

func concurrentIngests(t *testing.T, storeArgs ...string) {
	dir := t.TempDir()
	state := filepath.Join(dir, "s.jsonl")
	const n = 12
	var wg sync.WaitGroup
	codes := make([]int, n)
	for i := range n {
		in := filepath.Join(dir, fmt.Sprintf("in%d.jsonl", i))
		rec := fmt.Sprintf(`{"eventVersion":"1.10","eventID":"e%d","eventTime":"2026-10-25T00:00:%02dZ","eventSource":"s3.amazonaws.com","eventName":"CreateBucket","awsRegion":"us-east-1","recipientAccountId":"111111111111","requestParameters":{"bucketName":"b%d"},"userIdentity":{"type":"Root","arn":"arn:aws:iam::111111111111:root"}}`, i, i, i)
		if err := os.WriteFile(in, []byte(rec+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := sc(t, append([]string{"timeline", "ingest", "--state", state, "--telemetry", "off", "--in", in}, storeArgs...)...)
			codes[i] = r.code
			if r.code != 0 {
				t.Log(r.stderr)
			}
		}()
	}
	wg.Wait()
	for i, c := range codes {
		if c != 0 {
			t.Fatalf("ingest %d exited %d", i, c)
		}
	}
	out := sc(t, append([]string{"timeline", "export", "--state", state, "--telemetry", "off", "--out", "-"}, storeArgs...)...)
	if got := strings.Count(out.stdout, "\n"); got != n {
		t.Errorf("state holds %d rows after %d concurrent ingests, want %d", got, n, n)
	}
}

// The lock is exclusive: a second holder waits until the first lets go.
func TestStateLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "s.jsonl")
	unlock, err := lockState(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := lockState(ctx, path); err == nil {
		t.Fatal("a second lock was granted while the first is held")
	}
	unlock()
	unlock2, err := lockState(context.Background(), path)
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	unlock2()
}

// A lock that is never released (on platforms without flock, a lock file a
// crashed ingest left behind) must not make ingest wait forever: it gives
// up after lockWait with an error that names the lock file.
func TestStateLockTimesOut(t *testing.T) {
	saved := lockWait
	defer func() { lockWait = saved }()
	lockWait = 100 * time.Millisecond
	path := filepath.Join(t.TempDir(), "s.jsonl")
	unlock, err := lockState(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	done := make(chan error, 1)
	go func() {
		_, err := lockState(context.Background(), path)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), path+".lock") || !strings.Contains(err.Error(), "gave up") {
			t.Errorf("err %v, want a timeout naming the lock file", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("lockState still waiting after 5s")
	}
}

// When the snapshot is written and renamed but the directory cannot be
// synced, the data is in place: ingest succeeds and warns that durability
// is not confirmed.
func TestDirSyncFailureWarns(t *testing.T) {
	saved := syncDir
	defer func() { syncDir = saved }()
	syncDir = func(string) error { return errors.New("sync not supported") }
	dir := t.TempDir()
	in := filepath.Join(dir, "in.jsonl")
	_ = os.WriteFile(in, nil, 0o644)
	r := sc(t, "timeline", "ingest", "--db", "jsonl", "--state", filepath.Join(dir, "s.jsonl"), "--telemetry", "off", "--in", in)
	if r.code != 0 || !strings.Contains(r.stderr, "durability not confirmed") {
		t.Errorf("dir sync failure: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(dir, "s.jsonl")); err != nil {
		t.Errorf("state not written: %v", err)
	}
}

func TestBeforeText(t *testing.T) {
	at := time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		b    *view.Before
		want string
	}{
		{nil, "n/a"},
		{&view.Before{Known: true, From: "c0", FromAt: at, Default: "private"}, "the default when c0 created it"},
		{&view.Before{Known: true, From: "w1", FromAt: at}, "from w1 at"},
		{&view.Before{Reason: view.BeforeCoverageGap}, "coverage gap"},
		{&view.Before{Reason: view.BeforeLifetimeStart}, "lifetime began"},
		{&view.Before{Reason: view.BeforeOrderAmbiguous, OneOf: []string{"a", "b"}}, "one of the values from a, b"},
		{&view.Before{Reason: view.BeforeOrderAmbiguous}, "cannot be ordered"},
		{&view.Before{Reason: view.BeforeNotInLog}, "not in the log"},
	} {
		if got := beforeText(c.b); !strings.Contains(got, c.want) {
			t.Errorf("%+v: %q, want %q", c.b, got, c.want)
		}
	}
}
