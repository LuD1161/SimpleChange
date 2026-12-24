package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudtrail"
	cttypes "github.com/aws/aws-sdk-go-v2/service/cloudtrail/types"

	"github.com/LuD1161/SimpleChange/internal/awsingest"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/secret"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// storeStub serves one management-write record (the CreateUser fixture) on the
// ReadOnly=false stream and nothing on the others, each a single page. It lets
// the store-mode backfill run end to end without a real account.
type storeStub struct{ rec []byte }

func (s storeStub) LookupEvents(_ context.Context, in *cloudtrail.LookupEventsInput, _ ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
	if aws.ToString(in.NextToken) != "" {
		return &cloudtrail.LookupEventsOutput{}, nil
	}
	if aws.ToString(in.LookupAttributes[0].AttributeValue) != "false" {
		return &cloudtrail.LookupEventsOutput{}, nil
	}
	return &cloudtrail.LookupEventsOutput{Events: []cttypes.Event{{
		EventId:         aws.String("e115c0e8-fb9c-48d2-8b91-cce19173dc5c"),
		EventTime:       aws.Time(time.Date(2026, 10, 28, 8, 47, 28, 0, time.UTC)),
		CloudTrailEvent: aws.String(string(s.rec)),
	}}}, nil
}

// TestBackfillStoreModePostgres drives `backfill` against Postgres: the one
// management change lands with its stream's cursor, coverage is claimed, every
// stream's cursor is marked done, and a rerun skips them all.
func TestBackfillStoreModePostgres(t *testing.T) {
	dbURL := migratedDB(t) // skips when no test database is configured
	t.Setenv(secret.EnvKey, "0123456789abcdef0123456789abcdef")

	rec, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "cloudtrail", "iam_user_key_create_user.json"))
	if err != nil {
		t.Fatal(err)
	}
	orig := backfillClientsFn
	t.Cleanup(func() { backfillClientsFn = orig })
	backfillClientsFn = func(context.Context, string, string) (backfillClients, error) {
		return lookupOnly(func(string) awsingest.Lookup { return storeStub{rec: rec} }), nil
	}

	const role = "arn:aws:iam::111111111111:role/Ingest"
	tel := filepath.Join(t.TempDir(), "tel.jsonl")
	r := sc(t, "backfill", "--telemetry", tel, "--role-arn", role, "--external-id", "ext", "--account", "111111111111")
	if r.code != 0 {
		t.Fatalf("backfill code = %d; stderr %q", r.code, r.stderr)
	}
	bf := readSummaries(t, tel)[0].Store["backfill"].(map[string]any)
	if bf["events"].(float64) != 1 {
		t.Fatalf("backfill events = %v, want 1", bf["events"])
	}
	// Store mode prunes unused sessions once, at the end of the run.
	if sp, ok := readSummaries(t, tel)[0].Store["session_prune"].(map[string]any); !ok || sp["grace_seconds"].(float64) != 86400 {
		t.Errorf("session_prune = %v", readSummaries(t, tel)[0].Store["session_prune"])
	}

	ctx := context.Background()
	d, err := pgstore.Open(ctx, dbURL, pgstore.Options{})
	if err != nil {
		t.Fatal(pgstore.RedactURL(err.Error()))
	}
	defer d.Close()

	// The change landed under the default org.
	rows, err := d.EntityRows(ctx, "local", "arn:aws:iam::111111111111:user/temp-dd28cb")
	if err != nil || len(rows) != 1 {
		t.Fatalf("EntityRows = %d rows, %v; want 1", len(rows), err)
	}
	// The record was kept beside its row, read from the LookupEvents page
	// of the management stream.
	if raws, err := d.RawRecords(ctx, "local", "e115c0e8-fb9c-48d2-8b91-cce19173dc5c"); err != nil || len(raws) != 1 ||
		raws[0].RawRef != "lookupevents:111111111111/us-east-1/management#1" || rows[0].RawRef != raws[0].RawRef {
		t.Fatalf("raw records %+v %v (row raw_ref %q)", raws, err, rows[0].RawRef)
	}
	// The management stream's cursor committed, marked done.
	mgmtScope, _ := pgstore.Scope("111111111111", "us-east-1", "management")
	cur, ok, err := d.GetCursor(ctx, "local", timeline.SourceCloudTrail, mgmtScope)
	if err != nil || !ok || !strings.Contains(cur.Cursor, `"done":true`) {
		t.Fatalf("management cursor = %+v ok=%v err=%v; want done:true", cur, ok, err)
	}
	// Coverage was claimed for the stream the change fell in.
	cov, err := d.Coverage(ctx, "local")
	if err != nil || len(cov) == 0 {
		t.Fatalf("coverage = %d intervals, %v; want at least one", len(cov), err)
	}

	// A rerun resumes from the saved cursors: every stream is skipped as done
	// and no new event is read.
	tel2 := filepath.Join(t.TempDir(), "tel2.jsonl")
	r2 := sc(t, "backfill", "--telemetry", tel2, "--role-arn", role, "--external-id", "ext", "--account", "111111111111")
	if r2.code != 0 {
		t.Fatalf("rerun code = %d; stderr %q", r2.code, r2.stderr)
	}
	bf2 := readSummaries(t, tel2)[0].Store["backfill"].(map[string]any)
	// us-east-1: the management stream plus one per STS session event = 6.
	if bf2["streams_skipped"].(float64) != 6 {
		t.Fatalf("rerun streams_skipped = %v, want 6", bf2["streams_skipped"])
	}
	if bf2["events"].(float64) != 0 {
		t.Fatalf("rerun events = %v, want 0", bf2["events"])
	}
}

// multiStub serves several records on the ReadOnly=false stream, one page.
type multiStub struct{ recs []string }

func (s multiStub) LookupEvents(_ context.Context, in *cloudtrail.LookupEventsInput, _ ...func(*cloudtrail.Options)) (*cloudtrail.LookupEventsOutput, error) {
	if aws.ToString(in.NextToken) != "" || aws.ToString(in.LookupAttributes[0].AttributeValue) != "false" {
		return &cloudtrail.LookupEventsOutput{}, nil
	}
	out := &cloudtrail.LookupEventsOutput{}
	for i, r := range s.recs {
		out.Events = append(out.Events, cttypes.Event{EventId: aws.String("x"), EventTime: aws.Time(time.Date(2026, 10, 28, 8, 0, i, 0, time.UTC)),
			CloudTrailEvent: aws.String(r)})
	}
	return out, nil
}

// docs/adr/0012: backfill store mode keeps a write that made no row as a
// dropped write (re-reads are the store's to deduplicate: storetest).
func TestBackfillStoreModeKeepsDroppedWrites(t *testing.T) {
	dbURL := migratedDB(t) // skips when no test database is configured
	t.Setenv(secret.EnvKey, "0123456789abcdef0123456789abcdef")
	failed := `{"eventVersion":"1.10","eventID":"11111111-2222-3333-4444-000000000001","eventTime":"2026-10-28T08:00:00Z","awsRegion":"us-east-1",` +
		`"recipientAccountId":"111111111111","eventSource":"ec2.amazonaws.com","eventName":"AttachVerifiedAccessTrustProvider","readOnly":false,` +
		`"eventType":"AwsApiCall","eventCategory":"Management","errorCode":"AccessDenied","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/u"}}`
	orig := backfillClientsFn
	t.Cleanup(func() { backfillClientsFn = orig })
	backfillClientsFn = func(context.Context, string, string) (backfillClients, error) {
		return lookupOnly(func(string) awsingest.Lookup { return multiStub{recs: []string{failed}} }), nil
	}
	const role = "arn:aws:iam::111111111111:role/Ingest"
	ctx := context.Background()
	d, err := pgstore.Open(ctx, dbURL, pgstore.Options{})
	if err != nil {
		t.Fatal(pgstore.RedactURL(err.Error()))
	}
	defer d.Close()
	tel := filepath.Join(t.TempDir(), "tel.jsonl")
	if r := sc(t, "backfill", "--telemetry", tel, "--role-arn", role, "--external-id", "ext", "--account", "111111111111"); r.code != 0 {
		t.Fatalf("backfill code = %d; stderr %q", r.code, r.stderr)
	}
	if got := readSummaries(t, tel)[0].Ingest["events_dropped"]; got != 1 {
		t.Errorf("events_dropped %v, want 1", got)
	}
	s, err := d.DroppedWrites(ctx, "local", 10)
	if err != nil || s.Total != 1 || s.Reasons["failed"] != 1 || len(s.Calls) != 1 || s.Calls[0].EventName != "AttachVerifiedAccessTrustProvider" {
		t.Fatalf("dropped writes %+v %v", s, err)
	}
}

// A trail file's records carry the object they came from and their
// position in it, on the rows and on the kept record.
func TestBackfillStoreRawRefNamesTheObject(t *testing.T) {
	rec, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "cloudtrail", "iam_user_key_create_user.json"))
	if err != nil {
		t.Fatal(err)
	}
	read := []byte(`{"eventVersion":"1.10","eventID":"r0","eventTime":"2026-10-25T00:00:00Z","eventSource":"s3.amazonaws.com","eventName":"GetObject","readOnly":true,` +
		`"awsRegion":"us-east-1","recipientAccountId":"111111111111","userIdentity":{"type":"Root","arn":"arn:aws:iam::111111111111:root"}}`)
	norm := &normalize.Normalizer{Rules: rules.MustDefault(), Org: "local", Mode: timeline.ModeBackfill, Tel: &telemetry.Ingest{}}
	bs := newBackfillStore(nil, norm, "local", time.Now, nil)
	src := "s3://example-trail-bucket/AWSLogs/111111111111/CloudTrail/us-east-1/2026/10/25/f.json.gz"
	batch := bs.normalizePage(src, [][]byte{read, []byte("{"), rec})
	if len(batch) != 1 || batch[0].Raw == nil || batch[0].Raw.RawRef != src+"#3" || batch[0].Rows[0].RawRef != src+"#3" {
		t.Fatalf("batch %+v", batch)
	}
	if norm.Tel.RawRecordsKept.Load() != 1 || norm.Tel.RawRecordBytes.Load() != uint64(len(batch[0].Raw.Record)) {
		t.Errorf("raw telemetry: kept %d bytes %d", norm.Tel.RawRecordsKept.Load(), norm.Tel.RawRecordBytes.Load())
	}
}
