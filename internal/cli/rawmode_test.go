package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
)

const rawModeRecord = `{"eventVersion":"1.10","eventID":"raw-1","eventTime":"2026-10-25T00:00:00Z","eventSource":"s3.amazonaws.com","eventName":"PutBucketVersioning",` +
	`"awsRegion":"us-east-1","recipientAccountId":"111111111111","readOnly":false,"sourceIPAddress":"192.0.2.1","userAgent":"aws-cli/2","userIdentity":{"type":"Root","arn":"arn:aws:iam::111111111111:root"},` +
	`"requestParameters":{"bucketName":"example-bucket","VersioningConfiguration":{"Status":"Enabled"}},"responseElements":{"marker":"only in the full record"}}`

// Both modes open the full record while the log file is there. Without it,
// pointer mode shows the summary and says why; copy mode needs no file.
func TestRawModes(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	const full, gone = "only in the full record", "no longer exists"
	for _, c := range []struct {
		name, config string
		flags        []string
		needsFile    bool
	}{
		{"default", "{}", nil, true},
		{"flag copy", "{}", []string{"--raw", "copy"}, false},
		{"config copy", `{"raw_records":{"mode":"copy"}}`, nil, false},
		{"flag over config", `{"raw_records":{"mode":"copy"}}`, []string{"--raw", "pointer"}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			for name, body := range map[string]string{"in.jsonl": rawModeRecord + "\n", "c.json": c.config} {
				if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// A relative --in still gives a pointer that works from elsewhere.
			if r := sc(t, append([]string{"timeline", "ingest", "--config", "c.json", "--telemetry", "off", "--in", "in.jsonl"}, c.flags...)...); r.code != 0 || strings.Contains(r.stderr, "--raw copy") {
				t.Fatalf("%d %s", r.code, r.stderr)
			}
			raw := func() result { return sc(t, "timeline", "raw", "--telemetry", "off", "--event", "raw-1") }
			if r := raw(); r.code != 0 || !strings.Contains(r.stdout, full) || !strings.Contains(r.stdout, filepath.Join(dir, "in.jsonl")+"#L1") {
				t.Errorf("with the file: %d %s %s", r.code, r.stdout, r.stderr)
			}
			if err := os.Remove("in.jsonl"); err != nil {
				t.Fatal(err)
			}
			r := raw()
			if r.code != 0 || strings.Contains(r.stdout, gone) != c.needsFile || strings.Contains(r.stdout, full) == c.needsFile || !strings.Contains(r.stdout, "192.0.2.1") {
				t.Errorf("without the file: %d %s %s", r.code, r.stdout, r.stderr)
			}
			show := sc(t, "timeline", "show", "--telemetry", "off", "--verbose", "--entity", "arn:aws:s3:::example-bucket")
			if !strings.Contains(show.stdout, "from 192.0.2.1  user agent aws-cli/2") || !strings.Contains(show.stdout, `request {"bucketName":"example-bucket"`) {
				t.Errorf("show: %s %s", show.stdout, show.stderr)
			}
		})
	}
}

// Piped input has no file to open later: ingest says so and names the mode
// that keeps full records, whether or not telemetry is on.
func TestRawModePiped(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	for _, c := range []struct {
		mode string
		note bool
	}{{"pointer", true}, {"copy", false}} {
		t.Chdir(t.TempDir())
		r := scStdin(t, rawModeRecord+"\n", "timeline", "ingest", "--telemetry", "off", "--raw", c.mode, "--in", "-")
		if r.code != 0 || strings.Contains(r.stderr, "Use --raw copy") != c.note {
			t.Errorf("%s: %d %s", c.mode, r.code, r.stderr)
		}
		r = sc(t, "timeline", "raw", "--telemetry", "off", "--event", "raw-1")
		if r.code != 0 || strings.Contains(r.stdout, "not read from a file") != c.note {
			t.Errorf("%s: %s", c.mode, r.stdout)
		}
	}
}

func TestLogsAt(t *testing.T) {
	const cwd = "/work"
	dir, base, err := parseLogsAt("/work/logs=s3://example-bucket/AWSLogs/")
	if err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]string{
		"logs/111111111111/f.json.gz#3": "s3://example-bucket/AWSLogs/111111111111/f.json.gz#3",
		"/work/logs/f.json#1":           "s3://example-bucket/AWSLogs/f.json#1",
		"/work/logs2/f.json#1":          "/work/logs2/f.json#1",
		"other/f.json#1":                "/work/other/f.json#1",
		"s3://b/k#1":                    "s3://b/k#1",
	} {
		if got := pointer(ref, cwd, dir, base); got != want {
			t.Errorf("%s: %s, want %s", ref, got, want)
		}
	}
	for _, bad := range []string{"logs", "=s3://b", "logs=s3://", "logs=https://b", "logs=s3://b/k?x=1"} {
		if _, _, err := parseLogsAt(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	t.Chdir(t.TempDir())
	for _, args := range [][]string{{"--raw", "none"}, {"--logs-at", "x"}} {
		if r := scStdin(t, "", append([]string{"timeline", "ingest", "--telemetry", "off", "--in", "-"}, args...)...); r.code != 2 {
			t.Errorf("%v: %d %s", args, r.code, r.stderr)
		}
	}
}

func scStdin(t *testing.T, in string, args ...string) (r result) {
	t.Helper()
	withStdin(t, []byte(in), func() { r = sc(t, args...) })
	return r
}
