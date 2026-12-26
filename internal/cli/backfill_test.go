package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/LuD1161/SimpleChange/internal/awsenvtest"
	"github.com/LuD1161/SimpleChange/internal/awsingest"
)

// stubLookup serves one event per call and then ends the stream, tagging the
// event id with the attribute value so management and STS streams differ.
type stubLookup struct{}

func (stubLookup) LookupEvents(_ context.Context, in *cloudtrail.LookupEventsInput, _ ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
	val := aws.ToString(in.LookupAttributes[0].AttributeValue)
	id := "e-" + val
	rec := `{"eventID":"` + id + `","eventTime":"2026-06-01T00:00:00Z","eventSource":"s3.amazonaws.com","eventName":"PutObject"}`
	return &cloudtrail.LookupEventsOutput{Events: []cttypes.Event{{
		EventId:         aws.String(id),
		EventTime:       aws.Time(time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)),
		CloudTrailEvent: aws.String(rec),
	}}}, nil
}

func TestBackfillValidation(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{"missing all", []string{"backfill", "--telemetry", "off"}},
		{"missing external-id", []string{"backfill", "--telemetry", "off", "--role-arn", "arn:aws:iam::111111111111:role/Ingest", "--account", "111111111111"}},
		{"bad account", []string{"backfill", "--telemetry", "off", "--role-arn", "arn:aws:iam::111111111111:role/Ingest", "--external-id", "ext", "--account", "nope"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := sc(t, c.args...)
			if r.code != 2 {
				t.Fatalf("code = %d, want 2 (usage); stderr %q", r.code, r.stderr)
			}
		})
	}
}

// A failed backfill still writes a telemetry line naming the command, and its
// external ID never appears there.
func TestBackfillTelemetryRedactsExternalID(t *testing.T) {
	const secret = "super-secret-external-id"
	tel := filepath.Join(t.TempDir(), "tel.jsonl")
	// Bad account fails validation before any AWS call, so this is offline.
	r := sc(t, "backfill", "--telemetry", tel,
		"--role-arn", "arn:aws:iam::111111111111:role/Ingest",
		"--external-id", secret, "--account", "bad")
	if r.code != 2 {
		t.Fatalf("code = %d, want 2; stderr %q", r.code, r.stderr)
	}
	b, err := os.ReadFile(tel)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), secret) {
		t.Fatalf("telemetry leaked the external id: %s", b)
	}
	s := readSummaries(t, tel)[0]
	if s.Run.Command != "backfill" || s.Error == "" {
		t.Fatalf("summary %+v", s)
	}
	if !slices.Contains(s.Run.Args, redactedArg) {
		t.Fatalf("external id not redacted in args: %v", s.Run.Args)
	}
}

func TestRedactArgsExternalID(t *testing.T) {
	in := []string{"backfill", "--external-id", "ext", "--external-id=also", "--role-arn", "arn"}
	got := redactArgs(in)
	want := []string{"backfill", "--external-id", redactedArg, "--external-id=" + redactedArg, "--role-arn", "arn"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestOpenOutput(t *testing.T) {
	var stdout bytes.Buffer
	w, closeFn, err := openOutput("-", &stdout)
	if err != nil {
		t.Fatal(err)
	}
	if w != &stdout {
		t.Error(`openOutput("-") did not return stdout`)
	}
	if err := closeFn(); err != nil {
		t.Errorf("close for stdout should be a no-op: %v", err)
	}

	path := filepath.Join(t.TempDir(), "out.jsonl")
	fw, closeFile, err := openOutput(path, &stdout)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte("line\n")); err != nil {
		t.Fatal(err)
	}
	if err := closeFile(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "line\n" {
		t.Fatalf("file holds %q", b)
	}
}

// TestBackfillFullRunThroughCLI drives a complete backfill through the CLI with
// a stub client: us-east-1's management and STS streams each emit one record to
// stdout, and the run's counters land in the telemetry line under Store.backfill.
func TestBackfillFullRunThroughCLI(t *testing.T) {
	orig := backfillClientsFn
	t.Cleanup(func() { backfillClientsFn = orig })
	backfillClientsFn = func(context.Context, string, string) (backfillClients, error) {
		return lookupOnly(func(string) awsingest.Lookup { return stubLookup{} }), nil
	}

	tel := filepath.Join(t.TempDir(), "tel.jsonl")
	r := sc(t, "backfill", "--telemetry", tel,
		"--role-arn", "arn:aws:iam::111111111111:role/Ingest",
		"--external-id", "ext", "--account", "111111111111", "--out", "-")
	if r.code != 0 {
		t.Fatalf("code = %d, want 0; stderr %q", r.code, r.stderr)
	}
	// Default regions means just us-east-1, which runs the management stream plus
	// one stream per STS session event: 1 + 5 = six records, one per stream.
	const wantRecords = 6
	lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
	if len(lines) != wantRecords {
		t.Fatalf("stdout lines = %d, want %d:\n%s", len(lines), wantRecords, r.stdout)
	}
	if !strings.Contains(r.stdout, "e-false") || !strings.Contains(r.stdout, "e-AssumeRole") {
		t.Fatalf("stdout missing the management or a session stream's record:\n%s", r.stdout)
	}
	s := readSummaries(t, tel)[0]
	bf, ok := s.Store["backfill"].(map[string]any)
	if !ok {
		t.Fatalf("no backfill telemetry in Store: %+v", s.Store)
	}
	if bf["events"].(float64) != wantRecords {
		t.Fatalf("backfill events = %v, want %d", bf["events"], wantRecords)
	}
	if got := s.Sources["lookup"]["records"]; got != wantRecords {
		t.Fatalf("sources.lookup.records = %d, want %d (%v)", got, wantRecords, s.Sources)
	}
}

func TestAssumeRoleClientsBuildsPerRegion(t *testing.T) {
	awsenvtest.Isolate(t) // a developer's AWS_PROFILE must not fail the config load
	c, err := assumeRoleClients(context.Background(), "arn:aws:iam::111111111111:role/Ingest", "ext")
	if err != nil {
		t.Fatalf("assumeRoleClients: %v", err)
	}
	if c.lookup("us-east-1") == nil || c.trails == nil || c.objects("eu-west-1") == nil {
		t.Fatal("a client factory returned nil")
	}
}

// lookupOnly is a client set with LookupEvents only: no trail discovery, so
// --source auto reads LookupEvents.
func lookupOnly(lookup func(string) awsingest.Lookup) backfillClients {
	return backfillClients{lookup: lookup}
}
