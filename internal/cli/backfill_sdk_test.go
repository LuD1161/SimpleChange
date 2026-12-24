package cli

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/awsenvtest"
	"github.com/LuD1161/SimpleChange/internal/awsstub"
	"github.com/LuD1161/SimpleChange/internal/pgstore"
)

// TestBackfillCLIAssumesRoleThroughSDK runs `backfill` with the real client
// factory: the AWS SDK reads its configuration from the environment, which
// points every endpoint at the shared local stub (internal/awsstub, through
// AWS_ENDPOINT_URL). The stub answers STS AssumeRole and CloudTrail
// LookupEvents, so the test proves the command assumes the given role with
// the given external ID and reads CloudTrail with the role's credentials.
// No real AWS endpoint is contacted.
func TestBackfillCLIAssumesRoleThroughSDK(t *testing.T) {
	const (
		roleArn    = "arn:aws:iam::111111111111:role/SimpleChangeReadOnly"
		externalID = "stub-external-id-cli"
		assumedKey = "ASIASTUBASSUMEDCLI01"
	)
	stub := awsstub.New()
	stub.AssumedKey = assumedKey
	stub.ExternalID = externalID
	// One management write inside the default 90-day window.
	stub.Add(awsstub.Synthetic("cli-sdk-0001", "us-east-1", "PutObject", time.Now().Add(-time.Hour)))
	srv := httptest.NewServer(stub)
	t.Cleanup(srv.Close)

	// Only the stub: no shared config, no instance metadata, a synthetic caller.
	awsenvtest.Isolate(t) // nothing from the developer's own AWS environment
	dir := t.TempDir()
	for k, v := range map[string]string{
		"AWS_ENDPOINT_URL":            srv.URL,
		"AWS_REGION":                  "us-east-1",
		"AWS_ACCESS_KEY_ID":           "AKIASTUBCALLERCLI001",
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

	r := sc(t, "backfill", "--telemetry", "off", "--tps", "1000",
		"--role-arn", roleArn, "--external-id", externalID, "--account", "111111111111", "--out", "-")
	if r.code != 0 {
		t.Fatalf("code = %d; stderr %q", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, `"eventID":"cli-sdk-0001"`) {
		t.Fatalf("stdout missing the served record:\n%s", r.stdout)
	}
	assumes := stub.Assumes()
	if len(assumes) != 1 || assumes[0].Get("RoleArn") != roleArn || assumes[0].Get("ExternalId") != externalID {
		t.Fatalf("AssumeRole requests = %v, want one for the role with the external ID", assumes)
	}
	calls := stub.Calls()
	if len(calls) == 0 {
		t.Fatal("no LookupEvents requests reached the stub")
	}
	for _, c := range calls {
		if c.AccessKey != assumedKey {
			t.Fatalf("LookupEvents signed with %q, want the assumed role's key", c.AccessKey)
		}
	}
}
