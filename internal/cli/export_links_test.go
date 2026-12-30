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

// An AWS access key ID can appear again on a later, unrelated session: a
// change by one role signed with a key an earlier session of another role
// held gets no link in the export, and `timeline attribute` does not name
// that other session's account either. Both use the same role-checked join.
func TestExportServiceAccountReusedKey(t *testing.T) {
	const (
		issuer  = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
		oldSub  = "system:serviceaccount:payments:api"
		newSub  = "system:serviceaccount:build:runner"
		oldRole = "arn:aws:iam::111111111111:role/payments-api"
		newRole = "arn:aws:iam::111111111111:role/build-runner"
		newARN  = "arn:aws:sts::111111111111:assumed-role/build-runner/job"
	)
	assume := func(id, at, exp, key, role, arn, sub string) map[string]any {
		return map[string]any{
			"eventVersion": "1.11", "eventID": id, "eventTime": at, "eventSource": "sts.amazonaws.com",
			"eventName": "AssumeRoleWithWebIdentity", "awsRegion": "us-east-1", "recipientAccountId": "111111111111", "eventCategory": "Management", "readOnly": true,
			"userIdentity":      map[string]any{"type": "WebIdentityUser", "principalId": "x", "userName": sub, "identityProvider": "arn:aws:iam::111111111111:oidc-provider/" + issuer},
			"requestParameters": map[string]any{"roleArn": role, "roleSessionName": "s"},
			"responseElements": map[string]any{
				"credentials":                 map[string]any{"accessKeyId": key, "expiration": exp},
				"assumedRoleUser":             map[string]any{"arn": arn, "assumedRoleId": "AROAEXAMPLE:s"},
				"provider":                    "arn:aws:iam::111111111111:oidc-provider/" + issuer,
				"subjectFromWebIdentityToken": sub,
			},
		}
	}
	change := func(id, key string) map[string]any {
		return map[string]any{
			"eventVersion": "1.11", "eventID": id, "eventTime": "2026-10-26T12:10:00Z", "eventSource": "s3.amazonaws.com",
			"eventName": "CreateBucket", "awsRegion": "us-east-1", "recipientAccountId": "111111111111", "eventCategory": "Management", "readOnly": false,
			"userIdentity": map[string]any{"type": "AssumedRole", "arn": newARN, "accountId": "111111111111", "accessKeyId": key,
				"sessionContext": map[string]any{"sessionIssuer": map[string]any{"type": "Role", "arn": newRole, "accountId": "111111111111", "userName": "build-runner"}}},
			"requestParameters": map[string]any{"bucketName": "bucket-" + id},
		}
	}
	doc, err := json.Marshal(map[string]any{"Records": []any{
		assume("old", "2026-10-25T10:00:00Z", "2026-10-25T11:00:00Z", "ASIAEXAMPLEREUSE0001", oldRole, "arn:aws:sts::111111111111:assumed-role/payments-api/s", oldSub),
		assume("new", "2026-10-26T12:00:00Z", "2026-10-26T13:00:00Z", "ASIAEXAMPLEJOB000001", newRole, newARN, newSub),
		change("reused-key", "ASIAEXAMPLEREUSE0001"), change("own-key", "ASIAEXAMPLEJOB000001"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	in, state, out := filepath.Join(dir, "in.json"), filepath.Join(dir, "s.jsonl"), filepath.Join(dir, "attr.jsonl")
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
	links := map[string]string{}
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
		links[row.ID] = row.Actor.Key
	}
	if links["reused-key"] != "" || links["own-key"] != issuer+":"+newSub {
		t.Errorf("links %v", links)
	}
	if r := sc(t, "timeline", "attribute", "--state", state, "--telemetry", "off", "--out", out); r.code != 0 {
		t.Fatalf("attribute: %+v", r)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.Contains(l, `"reused-key"`) && strings.Contains(l, oldSub+`"`) && !strings.Contains(l, "was also issued by") {
			t.Errorf("attribute names the other role's account for the reused key: %s", l)
		}
		if strings.Contains(l, `"reused-key"`) && strings.Contains(l, `"actor_id":"`+issuer) && strings.Contains(l, oldSub) {
			t.Errorf("attribute names the other role's account: %s", l)
		}
	}
	if !strings.Contains(string(b), "reused-key") {
		t.Fatalf("attribute output lacks the change:\n%s", b)
	}
}
