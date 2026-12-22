package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
)

// TestBackfillCLIAssumesRoleThroughSDK runs `backfill` with the real client
// factory: the AWS SDK reads its configuration from the environment, which
// points every endpoint at a local stub (AWS_ENDPOINT_URL). The stub answers
// STS AssumeRole and CloudTrail LookupEvents, so the test proves the command
// assumes the given role with the given external ID and reads CloudTrail with
// the role's credentials. No real AWS endpoint is contacted.
func TestBackfillCLIAssumesRoleThroughSDK(t *testing.T) {
	const (
		roleArn    = "arn:aws:iam::111111111111:role/SimpleChangeReadOnly"
		externalID = "stub-external-id-cli"
		assumedKey = "ASIASTUBASSUMEDCLI01"
	)
	var (
		mu      sync.Mutex
		assumes []url.Values
		signed  []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.HasSuffix(r.Header.Get("X-Amz-Target"), ".LookupEvents") {
			var in struct {
				LookupAttributes []struct{ AttributeValue string }
			}
			if err := json.Unmarshal(body, &in); err != nil || len(in.LookupAttributes) != 1 {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			mu.Lock()
			signed = append(signed, r.Header.Get("Authorization"))
			mu.Unlock()
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			if in.LookupAttributes[0].AttributeValue != "false" {
				_, _ = fmt.Fprint(w, `{"Events":[]}`)
				return
			}
			rec := `{"eventVersion":"1.09","eventID":"cli-sdk-0001","eventTime":"2026-06-01T00:00:00Z","eventSource":"s3.amazonaws.com","eventName":"PutObject","awsRegion":"us-east-1","recipientAccountId":"111111111111"}`
			out, _ := json.Marshal(map[string]any{"Events": []map[string]any{{
				"EventId": "cli-sdk-0001", "EventName": "PutObject", "EventTime": 1780272000, "CloudTrailEvent": rec,
			}}})
			_, _ = w.Write(out)
			return
		}
		form, _ := url.ParseQuery(string(body))
		mu.Lock()
		assumes = append(assumes, form)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/xml")
		_, _ = fmt.Fprintf(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>%s</AccessKeyId><SecretAccessKey>stub</SecretAccessKey><SessionToken>stub</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>`,
			assumedKey, time.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	}))
	t.Cleanup(srv.Close)

	// Only the stub: no shared config, no instance metadata, a synthetic caller.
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
	if len(assumes) != 1 || assumes[0].Get("RoleArn") != roleArn || assumes[0].Get("ExternalId") != externalID {
		t.Fatalf("AssumeRole requests = %v, want one for the role with the external ID", assumes)
	}
	if len(signed) == 0 {
		t.Fatal("no LookupEvents requests reached the stub")
	}
	for _, h := range signed {
		if !strings.Contains(h, "Credential="+assumedKey+"/") {
			t.Fatalf("LookupEvents not signed with the assumed role's key: %q", h)
		}
	}
}
