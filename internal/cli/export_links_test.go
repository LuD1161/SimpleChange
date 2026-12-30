package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A pod's change is exported with its service account when the log holds the
// AssumeRoleWithWebIdentity that issued its key, and without one when only
// the session name matches.
func TestExportServiceAccount(t *testing.T) {
	const (
		issuer = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
		sub    = "system:serviceaccount:payments:api"
		role   = "arn:aws:iam::111111111111:role/payments-api"
		arn    = "arn:aws:sts::111111111111:assumed-role/payments-api/pod"
	)
	assume := map[string]any{
		"eventVersion": "1.11", "eventID": "assume", "eventTime": "2026-10-25T10:00:00Z", "eventSource": "sts.amazonaws.com",
		"eventName": "AssumeRoleWithWebIdentity", "awsRegion": "us-east-1", "recipientAccountId": "111111111111", "eventCategory": "Management", "readOnly": true,
		"userIdentity":      map[string]any{"type": "WebIdentityUser", "principalId": "x", "userName": sub, "identityProvider": "arn:aws:iam::111111111111:oidc-provider/" + issuer},
		"requestParameters": map[string]any{"roleArn": role, "roleSessionName": "pod"},
		"responseElements": map[string]any{
			"credentials":                 map[string]any{"accessKeyId": "ASIAEXAMPLEPOD000001", "expiration": "Oct 25, 2026, 11:00:00 AM"},
			"assumedRoleUser":             map[string]any{"arn": arn, "assumedRoleId": "AROAEXAMPLE:pod"},
			"provider":                    "arn:aws:iam::111111111111:oidc-provider/" + issuer,
			"subjectFromWebIdentityToken": sub,
		},
	}
	change := func(id, key string) map[string]any {
		return map[string]any{
			"eventVersion": "1.11", "eventID": id, "eventTime": "2026-10-25T10:05:00Z", "eventSource": "s3.amazonaws.com",
			"eventName": "CreateBucket", "awsRegion": "us-east-1", "recipientAccountId": "111111111111", "eventCategory": "Management", "readOnly": false,
			"userIdentity": map[string]any{"type": "AssumedRole", "arn": arn, "accountId": "111111111111", "accessKeyId": key,
				"sessionContext": map[string]any{"sessionIssuer": map[string]any{"type": "Role", "arn": role, "accountId": "111111111111", "userName": "payments-api"}}},
			"requestParameters": map[string]any{"bucketName": "bucket-" + id},
		}
	}
	doc, err := json.Marshal(map[string]any{"Records": []any{assume, change("own-key", "ASIAEXAMPLEPOD000001"), change("other-key", "ASIAEXAMPLEPOD000002")}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	in, state := filepath.Join(dir, "in.json"), filepath.Join(dir, "s.jsonl")
	if err := os.WriteFile(in, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", "off", "--in", in); r.code != 0 {
		t.Fatalf("ingest: %+v", r)
	}
	r := sc(t, "timeline", "export", "--state", state, "--telemetry", "off")
	if r.code != 0 {
		t.Fatalf("export: %+v", r)
	}
	got := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(r.stdout), "\n") {
		var row struct {
			ID    string `json:"source_event_id"`
			Actor struct {
				Key string `json:"entity_key"`
			} `json:"actor"`
		}
		if err := json.Unmarshal([]byte(l), &row); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
		got[row.ID] = row.Actor.Key
	}
	if len(got) != 2 || got["own-key"] != issuer+":"+sub || got["other-key"] != "" {
		t.Errorf("links %v", got)
	}
}
