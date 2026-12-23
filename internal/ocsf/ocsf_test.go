package ocsf

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/golden")

// observedAt is fixed so a snapshot does not move with the clock.
var observedAt = time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)

// seqIDs mints deterministic UUIDv7-shaped ids so the envelope id and
// correlation_id are stable across runs and still satisfy the schema's v7
// pattern.
func seqIDs() func() string {
	n := 0
	return func() string {
		n++
		return fmt.Sprintf("00000000-0000-7000-8000-%012d", n)
	}
}

func readFixture(t *testing.T, name string) *cloudtrail.Record {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "cloudtrail", name))
	if err != nil {
		t.Fatal(err)
	}
	var rec cloudtrail.Record
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return &rec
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
		t.Fatalf("%v (run go test ./internal/ocsf -update to create it)", err)
	}
	if string(want) != got {
		t.Errorf("%s differs from the golden file; run go test ./internal/ocsf -update and review the diff\n--- got ---\n%s", name, got)
	}
}

// TestFromRecordGolden maps the four identity kinds the brief names
// (assumed-role, IAM user, AWSService, and an error call), checks each
// envelope against the vendored schema, and compares it byte for byte with the
// reviewed OCSF output.
func TestFromRecordGolden(t *testing.T) {
	cases := []struct{ fixture, golden string }{
		{"asg_run_instances.json", "assumed_role.json"},      // AssumedRole, write, keyed off the caller's role
		{"iam_user_key_create_user.json", "iam_user.json"},   // IAMUser, keyed off the created user's ARN
		{"aws_service_assume_role.json", "aws_service.json"}, // AWSService, keyed off the resources[] role
		{"iam_user_key_describe.json", "error_denied.json"},  // denied read, keyed off the caller
	}
	id := seqIDs()
	for _, c := range cases {
		t.Run(c.golden, func(t *testing.T) {
			rec := readFixture(t, c.fixture)
			env, err := FromRecord(rec, Options{OrgID: "org_example", ObservedAt: observedAt, NewID: id})
			if err != nil {
				t.Fatalf("FromRecord: %v", err)
			}
			if err := env.Validate(); err != nil {
				t.Fatalf("envelope fails the schema: %v", err)
			}
			b, err := json.MarshalIndent(env, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			golden(t, c.golden, string(b)+"\n")
		})
	}
}

// TestFromRecordDeterministic: the same record maps to the same envelope,
// field for field, given the same options.
func TestFromRecordDeterministic(t *testing.T) {
	rec := readFixture(t, "iam_user_key_create_user.json")
	fixed := func() string { return "00000000-0000-7000-8000-000000000001" }
	a, err := FromRecord(rec, Options{OrgID: "org_example", ObservedAt: observedAt, NewID: fixed})
	if err != nil {
		t.Fatal(err)
	}
	b, err := FromRecord(rec, Options{OrgID: "org_example", ObservedAt: observedAt, NewID: fixed})
	if err != nil {
		t.Fatal(err)
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	if string(ja) != string(jb) {
		t.Errorf("not deterministic:\n%s\n%s", ja, jb)
	}
}

// TestEntityKeySources exercises each branch of the key derivation.
func TestEntityKeySources(t *testing.T) {
	cases := []struct{ fixture, want string }{
		{"iam_user_key_create_user.json", "aws:arn:aws:iam::111111111111:user/temp-dd28cb"},                                                      // responseElements ARN
		{"aws_service_assume_role.json", "aws:arn:aws:iam::222222222222:role/data-pipeline-role"},                                                // resources[] ARN
		{"iam_user_key_describe.json", "aws:arn:aws:iam::111111111111:user/deploy-legacy"},                                                       // caller ARN fallback
		{"asg_run_instances.json", "aws:arn:aws:iam::111111111111:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"}, // issuer role fallback
	}
	for _, c := range cases {
		t.Run(c.fixture, func(t *testing.T) {
			got, err := EntityKey(readFixture(t, c.fixture))
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Errorf("entity key = %q, want %q", got, c.want)
			}
		})
	}
}

// TestActivityMapping covers the verb classes activity() maps a write to, and
// that the readOnly flag wins for a read whatever its verb.
func TestActivityMapping(t *testing.T) {
	no := false
	cases := []struct {
		name     string
		readOnly *bool
		wantID   int
		wantName string
	}{
		{"CreateBucket", &no, 1, "Create"},
		{"RunInstances", &no, 1, "Create"},
		{"DeleteUser", &no, 4, "Delete"},
		{"TerminateInstances", &no, 4, "Delete"},
		{"UpdateFunctionCode", &no, 3, "Update"},
		{"PutBucketPolicy", &no, 3, "Update"},
		{"AuthorizeSecurityGroupIngress", &no, 3, "Update"},
		{"AssociateAddress", &no, 3, "Update"},
		{"CreateTags", &no, 3, "Update"},              // verb prefix says Create, but it tags an existing resource
		{"DeleteTags", &no, 3, "Update"},              // verb prefix says Delete, but it untags an existing resource
		{"InvokeModel", &no, 99, "Other"},             // a write-shaped verb with no mapped prefix
		{"GetObject", &no, 2, "Read"},                 // a read verb the flag did not mark
		{"DescribeInstances", boolp(true), 2, "Read"}, // readOnly wins
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := &cloudtrail.Record{EventName: c.name, ReadOnly: c.readOnly}
			id, name := activity(rec)
			if id != c.wantID || name != c.wantName {
				t.Errorf("activity(%s) = (%d,%q), want (%d,%q)", c.name, id, name, c.wantID, c.wantName)
			}
		})
	}
}

func boolp(b bool) *bool { return &b }

// TestNoEntityKey: a record that names no resource and no keyable caller is
// an error, not a silent drop. The record carries the fields FromRecord
// requires so it reaches the entity-key step, not an earlier input guard.
func TestNoEntityKey(t *testing.T) {
	rec := &cloudtrail.Record{
		EventSource: "health.amazonaws.com", EventName: "DescribeEvents", EventID: "x",
		RecipientAccountID: "111111111111", AWSRegion: "us-east-1", EventTime: observedAt,
	}
	rec.UserIdentity.Type = "AWSService"
	rec.UserIdentity.InvokedBy = "health.amazonaws.com"
	if _, err := FromRecord(rec, Options{OrgID: "org_example", ObservedAt: observedAt}); err == nil {
		t.Fatal("want an error for a record with no entity key")
	}
}

// TestFromRecordRejectsInvalidInput: FromRecord refuses inputs that would make
// an envelope the schema rejects, so a built envelope is always valid without
// schema-validating every record on the hot path.
func TestFromRecordRejectsInvalidInput(t *testing.T) {
	good := func() *cloudtrail.Record {
		return &cloudtrail.Record{
			EventSource: "s3.amazonaws.com", EventName: "PutBucketPolicy", EventID: "e1",
			RecipientAccountID: "111111111111", AWSRegion: "us-east-1", EventTime: observedAt,
			Resources: []cloudtrail.Resource{{ARN: "arn:aws:s3:::example-bucket", Type: "AWS::S3::Bucket"}},
		}
	}
	opts := Options{OrgID: "org_example", ObservedAt: observedAt, NewID: func() string { return "00000000-0000-7000-8000-000000000001" }}
	// The good record maps cleanly and validates.
	if env, err := FromRecord(good(), opts); err != nil {
		t.Fatalf("good record: %v", err)
	} else if err := env.Validate(); err != nil {
		t.Fatalf("good record envelope invalid: %v", err)
	}
	cases := []struct {
		name string
		mut  func(*cloudtrail.Record)
		opts Options
	}{
		{"nil record", nil, opts},
		{"empty org", func(*cloudtrail.Record) {}, Options{ObservedAt: observedAt}},
		{"whitespace org", func(*cloudtrail.Record) {}, Options{OrgID: "  ", ObservedAt: observedAt, NewID: opts.NewID}},
		{"org with inner space", func(*cloudtrail.Record) {}, Options{OrgID: "org a", ObservedAt: observedAt, NewID: opts.NewID}},
		{"non-uuid id", func(*cloudtrail.Record) {}, Options{OrgID: "org_example", ObservedAt: observedAt, NewID: func() string { return "not-a-uuid" }}},
		{"no eventID", func(r *cloudtrail.Record) { r.EventID = "" }, opts},
		{"no account", func(r *cloudtrail.Record) { r.RecipientAccountID = "" }, opts},
		{"no region", func(r *cloudtrail.Record) { r.AWSRegion = "" }, opts},
		{"zero time", func(r *cloudtrail.Record) { r.EventTime = time.Time{} }, opts},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var rec *cloudtrail.Record
			if c.mut != nil {
				rec = good()
				c.mut(rec)
			}
			if _, err := FromRecord(rec, c.opts); err == nil {
				t.Fatalf("want an error for %s", c.name)
			}
		})
	}
}
