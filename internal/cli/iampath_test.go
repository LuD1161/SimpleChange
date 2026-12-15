package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/view"
)

// iamRec is a synthetic IAM record (account 111111111111, example.com).
func iamRec(id, ts, name, extra string) string {
	return `{"eventVersion":"1.11","eventID":"` + id + `","eventTime":"` + ts + `","eventSource":"iam.amazonaws.com","eventName":"` + name +
		`","awsRegion":"us-east-1","recipientAccountId":"111111111111","userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_Admin_0123/ana@example.com","sessionContext":{"sessionIssuer":{"type":"Role","arn":"arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123"}}},` + extra + `}`
}

// TestIAMPathLifetimes covers board task T085: an IAM role created under
// a path has one timeline, reachable by the full ARN its sessions carry in
// sessionIssuer.arn; a role deleted and recreated under another path has
// two lifetimes, each with its own ARN; a role whose create was not read
// says its path is not known.
func TestIAMPathLifetimes(t *testing.T) {
	dir := t.TempDir()
	state, in := filepath.Join(dir, "s.jsonl"), filepath.Join(dir, "in.jsonl")
	recs := []string{
		iamRec("r1", "2026-10-25T00:00:00Z", "CreateRole", `"requestParameters":{"roleName":"app","path":"/service/","assumeRolePolicyDocument":"{}"},"responseElements":{"role":{"path":"/service/","roleName":"app","roleId":"AROAEXAMPLEAPP1","arn":"arn:aws:iam::111111111111:role/service/app"}}`),
		iamRec("r2", "2026-10-25T00:01:00Z", "PutRolePolicy", `"requestParameters":{"roleName":"app","policyName":"p","policyDocument":"{}"}`),
		// A call the role's own session makes: sessionIssuer.arn has the path.
		`{"eventVersion":"1.11","eventID":"r3","eventTime":"2026-10-25T00:02:00Z","eventSource":"iam.amazonaws.com","eventName":"PutRolePolicy","awsRegion":"us-east-1","recipientAccountId":"111111111111","requestParameters":{"roleName":"app","policyName":"q","policyDocument":"{}"},"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/app/run-1","sessionContext":{"sessionIssuer":{"type":"Role","arn":"arn:aws:iam::111111111111:role/service/app"}}}}`,
		iamRec("r4", "2026-10-26T00:00:00Z", "DeleteRole", `"requestParameters":{"roleName":"app"}`),
		iamRec("r5", "2026-10-26T00:01:00Z", "CreateRole", `"requestParameters":{"roleName":"app","path":"/batch/","assumeRolePolicyDocument":"{}"},"responseElements":{"role":{"path":"/batch/","roleName":"app","roleId":"AROAEXAMPLEAPP2","arn":"arn:aws:iam::111111111111:role/batch/app"}}`),
		iamRec("r6", "2026-10-26T00:02:00Z", "PutRolePolicy", `"requestParameters":{"roleName":"legacy","policyName":"p","policyDocument":"{}"}`),
	}
	if err := os.WriteFile(in, []byte(strings.Join(recs, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", "off", "--in", in); r.code != 0 {
		t.Fatalf("ingest: %s", r.stderr)
	}
	show := func(args ...string) result {
		return sc(t, append([]string{"timeline", "show", "--state", state, "--telemetry", "off"}, args...)...)
	}
	all := show("--entity", "arn:aws:iam::111111111111:role/app", "--all", "--json")
	var ent view.Entity
	if err := json.Unmarshal([]byte(all.stdout), &ent); err != nil {
		t.Fatalf("%v: %s", err, all.stdout)
	}
	if len(ent.Incarnations) != 2 || ent.Incarnations[0].ARN != "arn:aws:iam::111111111111:role/service/app" ||
		ent.Incarnations[1].ARN != "arn:aws:iam::111111111111:role/batch/app" || len(ent.Incarnations[0].Rows) != 4 {
		t.Fatalf("lifetimes %+v", ent.Incarnations)
	}
	// The sessionIssuer.arn of the role's own session finds the first lifetime,
	// with every change made to it, including the session's own.
	first := show("--entity", "arn:aws:iam::111111111111:role/service/app")
	if first.code != 0 || !strings.Contains(first.stdout, "arn arn:aws:iam::111111111111:role/service/app") ||
		!strings.Contains(first.stdout, "deleted 2026-10-26T00:00:00Z") || strings.Count(first.stdout, "PutRolePolicy") != 2 {
		t.Errorf("first lifetime:\n%s%s", first.stdout, first.stderr)
	}
	second := show("--entity", "arn:aws:iam::111111111111:role/batch/app")
	if !strings.Contains(second.stdout, "arn arn:aws:iam::111111111111:role/batch/app") || strings.Contains(second.stdout, "deleted") {
		t.Errorf("second lifetime:\n%s", second.stdout)
	}
	if r := show("--entity", "arn:aws:iam::111111111111:role/other/app"); r.code == 0 {
		t.Errorf("a path no lifetime has was accepted:\n%s", r.stdout)
	}
	legacy := show("--entity", "arn:aws:iam::111111111111:role/ops/legacy")
	if legacy.code != 0 || !strings.Contains(legacy.stdout, "IAM path not known") || !strings.Contains(legacy.stderr, "is known to have the path /ops/") {
		t.Errorf("legacy:\n%s%s", legacy.stdout, legacy.stderr)
	}
	// Export keeps the name-only subject: the key is one entity per name.
	exp := sc(t, "timeline", "export", "--state", state, "--telemetry", "off")
	if strings.Contains(exp.stdout, "role/service/app") || !strings.Contains(exp.stdout, `"subject":"arn:aws:iam::111111111111:role/app"`) {
		t.Errorf("export:\n%s", exp.stdout)
	}
}
