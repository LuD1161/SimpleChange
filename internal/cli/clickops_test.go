package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/attrib"
)

// Records for the console-detection cases. Everything is synthetic.
const (
	chromeUA   = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	ssoIssuer  = "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_ExampleAdmin_0123456789abcdef"
	ssoSession = "arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_ExampleAdmin_0123456789abcdef/person@example.com"
)

// consoleRecord is a successful management write of eventVersion 1.11 from
// an IAM Identity Center session, with the given user agent and no
// sessionCredentialFromConsole unless flag is set.
func consoleRecord(id, source, name string, at time.Time, ua string, flag bool, params map[string]any) map[string]any {
	rec := map[string]any{
		"eventVersion": "1.11", "eventID": id, "eventTime": at.UTC().Format(time.RFC3339),
		"eventSource": source, "eventName": name, "eventType": "AwsApiCall", "eventCategory": "Management",
		"awsRegion": "us-east-1", "recipientAccountId": "111111111111", "readOnly": false, "managementEvent": true,
		"sourceIPAddress": "192.0.2.10", "userAgent": ua, "requestParameters": params, "responseElements": nil,
		"userIdentity": map[string]any{
			"type": "AssumedRole", "principalId": "AROAEXAMPLE000000001:person@example.com",
			"arn": ssoSession, "accountId": "111111111111", "accessKeyId": "ASIAEXAMPLE000000001",
			"sessionContext": map[string]any{
				"sessionIssuer": map[string]any{"type": "Role", "principalId": "AROAEXAMPLE000000001", "arn": ssoIssuer,
					"accountId": "111111111111", "userName": "AWSReservedSSO_ExampleAdmin_0123456789abcdef"},
				"attributes": map[string]any{"creationDate": at.Add(-time.Hour).UTC().Format(time.RFC3339), "mfaAuthenticated": "false"},
			},
		},
	}
	if flag {
		rec["sessionCredentialFromConsole"] = "true"
	}
	return rec
}

func writeRecords(t *testing.T, recs ...map[string]any) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"Records": recs})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "records.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// An IAM Identity Center session calling IAM from a browser, on records that
// carry no sessionCredentialFromConsole, is ClickOps at medium confidence.
// The console flag still gives high confidence. Sign-in steps, Cognito
// traffic from a browser and List calls logged as writes are not ClickOps.
func TestClickOpsBrowserSSO(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	role := map[string]any{"roleName": "example-app", "assumeRolePolicyDocument": `{"Version":"2012-10-17","Statement":[]}`}
	policy := map[string]any{"policyName": "example-app-policy", "policyDocument": `{"Version":"2012-10-17","Statement":[]}`}
	attach := map[string]any{"roleName": "example-app", "policyArn": "arn:aws:iam::111111111111:policy/example-app-policy"}
	var recs []map[string]any
	burst := []string{}
	for i, start := range []time.Time{t0, t0.Add(20 * time.Minute)} {
		suffix := []string{"a", "b"}[i]
		r1 := consoleRecord("burst-"+suffix+"-1", "iam.amazonaws.com", "CreateRole", start, chromeUA, false, withName(role, "roleName", "example-app-"+suffix))
		r2 := consoleRecord("burst-"+suffix+"-2", "iam.amazonaws.com", "CreatePolicy", start, chromeUA, false, withName(policy, "policyName", "example-app-policy-"+suffix))
		r3 := consoleRecord("burst-"+suffix+"-3", "iam.amazonaws.com", "AttachRolePolicy", start.Add(time.Second), chromeUA, false,
			map[string]any{"roleName": "example-app-" + suffix, "policyArn": "arn:aws:iam::111111111111:policy/example-app-policy-" + suffix})
		recs = append(recs, r1, r2, r3)
		burst = append(burst, "burst-"+suffix+"-1", "burst-"+suffix+"-2", "burst-"+suffix+"-3")
	}
	flagged := consoleRecord("flagged", "iam.amazonaws.com", "AttachRolePolicy", t0.Add(time.Hour), chromeUA, true, attach)
	cli := consoleRecord("cli", "iam.amazonaws.com", "AttachRolePolicy", t0.Add(time.Hour), "aws-cli/2.22.0 Python/3.12.6 Linux/6.1 exe/x86_64", false, attach)
	viaService := consoleRecord("via-service", "iam.amazonaws.com", "AttachRolePolicy", t0.Add(time.Hour), chromeUA, false, attach)
	viaService["userIdentity"].(map[string]any)["invokedBy"] = "cloudformation.amazonaws.com"
	signin := consoleRecord("signin-token", "signin.amazonaws.com", "GetSigninToken", t0.Add(2*time.Hour), chromeUA, false, nil)
	cognitoSSO := consoleRecord("cognito-sso", "cognito-idp.amazonaws.com", "UpdateUserPoolClient", t0.Add(2*time.Hour), chromeUA, false,
		map[string]any{"userPoolId": "us-east-1_EXAMPLE1", "clientId": "exampleclientid0001"})
	cognitoApp := consoleRecord("cognito-app", "cognito-idp.amazonaws.com", "GetTokensFromRefreshToken", t0.Add(2*time.Hour), chromeUA, false,
		map[string]any{"clientId": "exampleclientid0001"})
	cognitoApp["userIdentity"] = map[string]any{"type": "Unknown", "principalId": "Anonymous"}
	list := consoleRecord("list-as-write", "ram.amazonaws.com", "ListPermissionAssociations", t0.Add(2*time.Hour), chromeUA, false, map[string]any{})
	recs = append(recs, flagged, cli, viaService, signin, cognitoSSO, cognitoApp, list)

	got := attributeFiles(t, []string{writeRecords(t, recs...)})
	for _, id := range burst {
		ev, ok := got[id]
		if !ok {
			t.Errorf("%s: not attributed", id)
			continue
		}
		a := ev.Attribution
		if !a.ClickOps || a.ClickOpsConfidence != attrib.Medium || a.Path != attrib.PathConsole {
			t.Errorf("%s: clickops %v (%s), path %s; want ClickOps at medium confidence", id, a.ClickOps, a.ClickOpsConfidence, a.Path)
		}
		if !hasEvidence(a.Evidence, "calling from a browser") {
			t.Errorf("%s: no browser evidence: %v", id, a.Evidence)
		}
	}
	if a := got["flagged"].Attribution; !a.ClickOps || a.ClickOpsConfidence != attrib.High {
		t.Errorf("flagged: clickops %v (%s), want high", a.ClickOps, a.ClickOpsConfidence)
	}
	for _, id := range []string{"cli", "via-service", "cognito-sso", "cognito-app"} {
		ev, ok := got[id]
		if !ok {
			continue // not a row: certainly not ClickOps
		}
		if a := ev.Attribution; a.ClickOps || a.ClickOpsConfidence != "" || a.Path == attrib.PathConsole {
			t.Errorf("%s: clickops %v (%s), path %s; want no ClickOps", id, a.ClickOps, a.ClickOpsConfidence, a.Path)
		}
	}
	for _, id := range []string{"signin-token", "list-as-write"} {
		if ev, ok := got[id]; ok {
			t.Errorf("%s: kept as a change (clickops %v); a sign-in step or a List call changes nothing", id, ev.Attribution.ClickOps)
		}
	}
}

func withName(m map[string]any, key, v string) map[string]any {
	out := make(map[string]any, len(m))
	for k, x := range m {
		out[k] = x
	}
	out[key] = v
	return out
}

func hasEvidence(ev []string, part string) bool {
	for _, e := range ev {
		if strings.Contains(e, part) {
			return true
		}
	}
	return false
}

// GetSigninToken from a session joined to Identity Center's Federate is a
// sign-in step: it is not kept as a change, so it is never ClickOps, while
// the session's real console write still is.
func TestGetSigninTokenAfterFederate(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(ssoMgmtDir, "console_ec2_authorize_ingress.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	const tokenID = "7e570000-0000-4000-8000-0000000002f2"
	rec["eventID"], rec["eventSource"], rec["eventName"] = tokenID, "signin.amazonaws.com", "GetSigninToken"
	rec["requestParameters"], rec["resources"] = nil, nil
	files := []string{writeRecords(t, rec),
		filepath.Join(ssoMgmtDir, "mgmt_federate.json"),
		filepath.Join(ssoMgmtDir, "console_ec2_authorize_ingress.json")}
	got := attributeFiles(t, files)
	if ev, ok := got[tokenID]; ok {
		t.Errorf("GetSigninToken kept as a change: clickops %v", ev.Attribution.ClickOps)
	}
	if a := got["7e570000-0000-4000-8000-000000000211"].Attribution; !a.ClickOps || a.ClickOpsConfidence != attrib.High {
		t.Errorf("the session's console write: clickops %v (%s), want high", a.ClickOps, a.ClickOpsConfidence)
	}
}
