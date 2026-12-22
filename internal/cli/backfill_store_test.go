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
	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/secret"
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
	orig := assumeRoleClientsFn
	t.Cleanup(func() { assumeRoleClientsFn = orig })
	assumeRoleClientsFn = func(context.Context, string, string) (func(string) awsingest.Lookup, error) {
		return func(string) awsingest.Lookup { return storeStub{rec: rec} }, nil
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
