package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
)

// timeline raw prints a change's stored record and where it was read, for
// the given org only; a JSONL ingest reads from a file and line.
func TestTimelineRaw(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	dir := t.TempDir()
	state, in := filepath.Join(dir, "s.jsonl"), filepath.Join(dir, "in.jsonl")
	rec := `{"eventVersion":"1.10","eventID":"raw-1","eventTime":"2026-10-25T00:00:00Z","eventSource":"s3.amazonaws.com","eventName":"PutBucketVersioning",` +
		`"awsRegion":"us-east-1","recipientAccountId":"111111111111","readOnly":false,"userIdentity":{"type":"Root","arn":"arn:aws:iam::111111111111:root"},` +
		`"requestParameters":{"bucketName":"example-bucket","VersioningConfiguration":{"Status":"Enabled"}}}`
	read := `{"eventVersion":"1.10","eventID":"raw-2","eventTime":"2026-10-25T00:00:01Z","eventSource":"s3.amazonaws.com","eventName":"GetBucketVersioning",` +
		`"awsRegion":"us-east-1","recipientAccountId":"111111111111","readOnly":true,"userIdentity":{"type":"Root","arn":"arn:aws:iam::111111111111:root"},` +
		`"requestParameters":{"bucketName":"example-bucket"}}`
	if err := os.WriteFile(in, []byte(read+"\n"+rec+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", "off", "--in", in); r.code != 0 {
		t.Fatal(r.stderr)
	}
	r := sc(t, "timeline", "raw", "--state", state, "--telemetry", "off", "--event", "raw-1")
	if r.code != 0 || !strings.Contains(r.stdout, "# event raw-1  account 111111111111  at 2026-10-25T00:00:00Z") ||
		!strings.Contains(r.stdout, "# read from "+in+"#L2") || !strings.Contains(r.stdout, `"VersioningConfiguration": {`) {
		t.Errorf("raw: %d %s %s", r.code, r.stdout, r.stderr)
	}
	r = sc(t, "timeline", "raw", "--state", state, "--telemetry", "off", "--event", "raw-1", "--json")
	var out struct {
		Org     string `json:"org_id"`
		ID      string `json:"id"`
		Records []struct {
			RawRef string         `json:"raw_ref"`
			Record map[string]any `json:"record"`
		} `json:"records"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil || out.Org != "local" || out.ID != "raw-1" || len(out.Records) != 1 ||
		out.Records[0].Record["eventName"] != "PutBucketVersioning" || out.Records[0].RawRef != in+"#L2" {
		t.Errorf("--json: %v %s", err, r.stdout)
	}
	// A read made no change, so it kept no record; another org has none;
	// --event is required.
	for _, args := range [][]string{{"--event", "raw-2"}, {"--event", "raw-1", "--org", "other"}, {"--event", "nope"}} {
		r := sc(t, append([]string{"timeline", "raw", "--state", state, "--telemetry", "off"}, args...)...)
		if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "no CloudTrail record is kept") {
			t.Errorf("%v: %d %q %s", args, r.code, r.stdout, r.stderr)
		}
	}
	if r := sc(t, "timeline", "raw", "--state", state, "--telemetry", "off"); r.code != 2 {
		t.Errorf("no --event: %d", r.code)
	}
	if r := sc(t, "timeline", "raw", "--state", filepath.Join(dir, "missing", "x.jsonl"), "--telemetry", "off", "--event", "raw-1"); r.code != 1 {
		t.Errorf("empty state: %d %s", r.code, r.stderr)
	}
}
