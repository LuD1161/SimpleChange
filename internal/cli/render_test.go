package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/secret"
	"github.com/LuD1161/SimpleChange/internal/timeline"
	"github.com/LuD1161/SimpleChange/internal/view"
)

// A synthetic account with these shapes: a role
// created, then in one second policies attached and detached and its trust
// policy replaced, then deleted; a bucket whose policy two actors change;
// a user given an access key. Both views are compared with reviewed output.
func TestShowValuesGolden(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, "s.jsonl")
	in := filepath.Join(dir, "in.jsonl")
	ci := `"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/ci-deploy/pipeline-run","sessionContext":{"sessionIssuer":{"type":"Role","arn":"arn:aws:iam::111111111111:role/ci-deploy"}}}`
	alice := `"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_Admin_1/alice@example.com","onBehalfOf":{"userId":"u-1","identityStoreArn":"arn:aws:identitystore::111111111111:identitystore/d-1"}}`
	rec := func(id, ts, src, name, params, who string) string {
		return `{"eventVersion":"1.10","eventID":"` + id + `","eventTime":"2026-10-25T00:` + ts + `Z","eventSource":"` + src + `.amazonaws.com","eventName":"` + name +
			`","awsRegion":"us-east-1","recipientAccountId":"111111111111","requestParameters":{` + params + `},` + who + `}`
	}
	trust := func(svc string) string {
		return `"assumeRolePolicyDocument":"{\"Version\": \"2012-10-17\", \"Statement\": [{\"Effect\": \"Allow\", \"Principal\": {\"Service\": \"` + svc + `.amazonaws.com\"}, \"Action\": \"sts:AssumeRole\"}]}"`
	}
	stmt := func(sid string) string {
		return `{"Sid":"` + sid + `","Effect":"Allow","Principal":{"Service":"cloudtrail.amazonaws.com"},"Action":"s3:PutObject","Resource":"arn:aws:s3:::example-logs/*"}`
	}
	recs := []string{
		rec("r1", "00:00", "iam", "CreateRole", `"roleName":"example-role",`+trust("ec2"), ci),
		rec("r2", "00:03", "iam", "AttachRolePolicy", `"roleName":"example-role","policyArn":"arn:aws:iam::aws:policy/ReadOnlyAccess"`, ci),
		rec("r3", "00:03", "iam", "AttachRolePolicy", `"roleName":"example-role","policyArn":"arn:aws:iam::aws:policy/SecurityAudit"`, ci),
		rec("r4", "00:03", "iam", "DetachRolePolicy", `"roleName":"example-role","policyArn":"arn:aws:iam::aws:policy/ReadOnlyAccess"`, ci),
		rec("r5", "00:03", "iam", "UpdateAssumeRolePolicy", `"roleName":"example-role","policyDocument":"{\"Version\": \"2012-10-17\", \"Statement\": [{\"Effect\": \"Allow\", \"Principal\": {\"Service\": \"lambda.amazonaws.com\"}, \"Action\": \"sts:AssumeRole\"}]}"`, ci),
		rec("r6", "00:04", "iam", "DeleteRole", `"roleName":"example-role"`, ci),
		rec("b1", "01:00", "s3", "CreateBucket", `"bucketName":"example-logs"`, ci),
		rec("b2", "01:01", "s3", "PutBucketPolicy", `"bucketName":"example-logs","bucketPolicy":{"Version":"2012-10-17","Statement":[`+stmt("Write")+`]}`, ci),
		rec("b3", "01:02", "s3", "PutBucketPolicy", `"bucketName":"example-logs","bucketPolicy":{"Version":"2012-10-17","Statement":[`+stmt("Write")+`,`+stmt("WriteAgain")+`]}`, alice),
		rec("b4", "01:03", "s3", "PutBucketLifecycle", `"bucketName":"example-logs","LifecycleConfiguration":{"Rule":{"ID":"expire-after-one-day","Status":"Enabled","Filter":{"Prefix":""},"Expiration":{"Days":1}}}`, alice),
		rec("u1", "02:00", "iam", "CreateUser", `"userName":"example-user"`, ci),
		rec("u2", "02:00", "iam", "AttachUserPolicy", `"userName":"example-user","policyArn":"arn:aws:iam::aws:policy/AdministratorAccess"`, ci),
	}
	if err := os.WriteFile(in, []byte(strings.Join(recs, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", "off", "--in", in, "--window-from", "2026-10-24T00:00:00Z", "--window-to", "2026-10-26T00:00:00Z"); r.code != 0 {
		t.Fatalf("ingest %s", r.stderr)
	}
	for _, entity := range []string{"arn:aws:iam::111111111111:role/example-role", "arn:aws:s3:::example-logs", "arn:aws:iam::111111111111:user/example-user"} {
		name := "values-" + strings.NewReplacer(":", "_", "/", "_").Replace(entity)
		for _, mode := range []struct{ suffix, flag string }{{".txt", "--all"}, {".verbose.txt", "-v"}} {
			r := sc(t, "timeline", "show", "--state", state, "--telemetry", "off", "--entity", entity, "--all", mode.flag)
			if r.code != 0 {
				t.Fatalf("show %s %s: %s", entity, mode.flag, r.stderr)
			}
			golden(t, name+mode.suffix, stableRules(t, strings.ReplaceAll(r.stdout, dir, "<tmp>")))
		}
	}
}

// stableRules replaces the rule-set version (it carries a hash of the rule
// file) so a rule edit does not rewrite every verbose golden file.
func stableRules(t *testing.T, s string) string {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(s, rs.NormalizerVersion, "<rules version>")
}

func row(id, action, src string, at time.Time, cs ...timeline.Changed) timeline.Row {
	return timeline.Row{SourceEventID: id, Action: action, SourceAction: src, OccurredAt: at, Outcome: timeline.OutcomeSuccess, Changed: cs,
		Actor: timeline.Actor{SourceIdentity: "arn:aws:iam::111111111111:user/example"}}
}

func renderText(t *testing.T, e *view.Entity, o renderOpts) string {
	t.Helper()
	var b strings.Builder
	if err := render(&b, e, nil, o); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// The cases the golden files do not reach: every kind of before, a lone
// order note, a secret path, a failed call, values that need escaping.
func TestRenderCases(t *testing.T) {
	at := time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)
	long := json.RawMessage(`"` + strings.Repeat("é", 100) + `"`)
	set := func(p, v string) timeline.Changed {
		return timeline.Changed{Path: p, After: json.RawMessage(v), AfterKnown: v != ""}
	}
	create := row("c0", "create", "CreateBucket", at, set("acl", `"private"`))
	other := row("w9", "update", "PutBucketTagging", at, timeline.Changed{Path: "p9", Op: timeline.OpAdd, After: json.RawMessage(`"k"`), AfterKnown: true})
	upd := row("w1", "update", "PutBucketPolicy", at.Add(time.Second),
		set("policy", `{"Statement":{"Sid":"a"}}`), set("p2", `"x\u001b[2Jy"`), set("p3", ""), set("password", `"leak"`),
		set("p5", string(long)), set("p6", `"v"`), set("p7", `"v"`), set("p8", `"v"`), set("p9", `""`), set("p10", `null`), set("*", ""))
	failed := row("f1", "update", "PutBucketAcl", at.Add(2*time.Second), set("acl", `"public-read"`))
	failed.Outcome, failed.ErrorCode = timeline.OutcomeFailure, "AccessDenied"
	failed.Actor.SourceIdentity = "arn:aws:iam::111111111111:user/other"
	cv := func(c timeline.Changed, b *view.Before) view.ChangedView {
		return view.ChangedView{Changed: c, Before: b}
	}
	e := &view.Entity{Subject: "arn:aws:s3:::b", Rows: []view.RowView{
		{Row: create, Incarnation: "i", Changes: []view.ChangedView{cv(create.Changed[0], nil)}},
		{Row: other, Incarnation: "i", Changes: []view.ChangedView{cv(other.Changed[0], &view.Before{Known: true, From: "c0", FromAt: at})}},
		{Row: upd, Incarnation: "i", Flags: []string{view.FlagOrderAmbiguous}, Changes: []view.ChangedView{
			cv(upd.Changed[0], &view.Before{Known: true, From: "c0", FromAt: at, Default: "private, the documented default"}),
			cv(upd.Changed[1], &view.Before{Reason: view.BeforeCoverageGap}),
			cv(upd.Changed[2], &view.Before{Reason: view.BeforeLifetimeStart}),
			cv(upd.Changed[3], &view.Before{Known: true, From: "c0", FromAt: at}),
			cv(upd.Changed[4], &view.Before{Reason: view.BeforeOrderAmbiguous}),
			cv(upd.Changed[5], &view.Before{Reason: view.BeforeOrderAmbiguous, OneOf: []string{"c0", "w9", view.CandidateUnknown}}),
			cv(upd.Changed[6], &view.Before{Reason: view.BeforeOrderAmbiguous, OneOf: []string{"c0"}}),
			cv(upd.Changed[7], &view.Before{Known: true, From: "gone", FromAt: at}),
			cv(upd.Changed[8], &view.Before{Known: true, From: "w9", FromAt: at}),
			cv(upd.Changed[9], &view.Before{Reason: view.BeforeNotInLog}),
			cv(upd.Changed[10], nil),
		}},
		{Row: failed, Incarnation: "i", Changes: []view.ChangedView{cv(failed.Changed[0], nil)}},
	}, Incarnations: []view.Incarnation{{ID: "i", StartKnown: true, Start: at, Rows: []int{0, 1, 2, 3}}}}
	secret := func(p string) bool { return p == "password" }
	got := renderText(t, e, renderOpts{secret: secret})
	for _, want := range []string{
		"acl = private",
		"p9 + k",
		"policy: the create's default: private, the documented default -> {\"Statement\":{\"Sid\":\"a\"}}",
		`p2: unknown (coverage gap) -> "x\x1b[2Jy"`,
		"p3: unknown (before our first record of it) -> value not in the log",
		"password: none (not set at create) -> value withheld (secret field)",
		"p5: unknown (same-second writes cannot be ordered) -> " + strings.Repeat("é", 60) + "…(200 bytes)",
		"p6: one of none (not set at create) | unknown | value not in the log -> v",
		"p7: none (not set at create) -> v",
		"p8: value not in the log -> v",
		"p9: after + k -> (empty)",
		"p10: value not in the log -> (none)",
		"changed, details not in the log",
		"      " + orderNote,
		"attempted acl = public-read",
		"by arn:aws:iam::111111111111:user/other",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("default view lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "leak") || strings.Contains(got, "\x1b") {
		t.Errorf("a secret or a raw control character was printed:\n%s", got)
	}
	if n := strings.Count(got, "user/example  ["); n != 1 {
		t.Errorf("the unchanged actor is printed %d times, want once:\n%s", n, got)
	}
	v := renderText(t, e, renderOpts{verbose: true, secret: secret})
	for _, want := range []string{"p5: unknown (same-second writes cannot be ordered) -> " + strings.Repeat("é", 100) + "\n",
		"before: none (not set at create)", "before source: from c0 at", "flags: order_ambiguous", "event w1"} {
		if !strings.Contains(v, want) {
			t.Errorf("verbose view lacks %q:\n%s", want, v)
		}
	}
	if strings.Count(v, "user/example  [") != 3 || strings.Contains(v, "leak") {
		t.Errorf("verbose view: actor not on every row, or a secret printed:\n%s", v)
	}
	if rs, err := rules.Default(); err != nil || !rs.NamesSecret("loginProfile.password") || rs.NamesSecret("bucketPolicy") {
		t.Errorf("the rule set's secret-field guard: %v", err)
	}
	// Without a guard function every path is printable.
	if got := renderText(t, &view.Entity{}, renderOpts{}); !strings.HasPrefix(got, "  (no rows of its own)") {
		t.Errorf("empty entity: %q", got)
	}
}

func TestStatementDiff(t *testing.T) {
	for _, c := range []struct{ before, after, want string }{
		{`{"Statement":[{"Sid":"a"}]}`, `{"Statement":[{"Sid":"a"},{"Sid":"b"}]}`, "  (+1 statement)"},
		{`{"Statement":[{"Sid":"a"},{"Sid":"b"}]}`, `{"Statement":{"Sid":"c"}}`, "  (+1 statement, -2 statements)"},
		{`"{\"Statement\": [{\"Sid\": \"a\"}]}"`, `{"Statement":[{"Sid":"a"}]}`, "  (statements unchanged)"},
		{`{"Statement":"x"}`, `{"Statement":[]}`, ""},
		{`"private"`, `{"Statement":[]}`, ""},
		{`{"Statement":[]}`, `{"Rules":[]}`, ""},
	} {
		if got := statementDiff(json.RawMessage(c.before), json.RawMessage(c.after)); got != c.want {
			t.Errorf("%s -> %s: %q, want %q", c.before, c.after, got, c.want)
		}
	}
	if got := plain(json.RawMessage(`{bad`)); got != "{bad" {
		t.Errorf("invalid JSON: %q", got)
	}
}

// Shapes of older CloudTrail (eventVersion 1.05), replayed with synthetic
// records: the S3 console's own user agent, a managed policy's versions from
// its create on, a login profile's password changed after the profile was
// created, a denied call whose record has no request parameters, and a
// failed call in the second its user was deleted.
func TestShowOlderRecordShapesGolden(t *testing.T) {
	// The request line shows a secret's fingerprint, which depends on the key.
	t.Setenv(secret.EnvKey, "0123456789abcdef0123456789abcdef")
	dir := t.TempDir()
	state := filepath.Join(dir, "s.jsonl")
	in := filepath.Join(dir, "in.jsonl")
	const admin = `"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/example-admin","accountId":"111111111111","userName":"example-admin"}`
	const other = `"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/example-other","accountId":"111111111111","userName":"example-other"}`
	const policy = "arn:aws:iam::111111111111:policy/example-policy"
	acl := func(grantee string) string {
		return `"AccessControlPolicy":{"AccessControlList":{"Grant":{"Grantee":{"URI":"` + grantee + `"},"Permission":"READ"}}}`
	}
	rec := func(id, ts, src, name, ua, body, who string) string {
		return `{"eventVersion":"1.05","eventID":"` + id + `","eventTime":"2017-02-20T01:` + ts + `Z","eventSource":"` + src + `.amazonaws.com","eventName":"` + name +
			`","awsRegion":"us-east-1","recipientAccountId":"111111111111","userAgent":"` + ua + `",` + body + `,` + who + `}`
	}
	const cli = "aws-cli/1.11.0 Python/2.7.12 Linux/4.4.0 botocore/1.5.0"
	recs := []string{
		rec("p1", "00:00", "iam", "CreatePolicy", cli, `"requestParameters":{"policyName":"example-policy","policyDocument":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:GetObject\",\"Resource\":\"*\"}]}"},"responseElements":{"policy":{"arn":"`+policy+`","defaultVersionId":"v1"}}`, admin),
		rec("p2", "00:01", "iam", "CreatePolicyVersion", cli, `"requestParameters":{"policyArn":"`+policy+`","setAsDefault":true,"policyDocument":"{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"s3:ListBucket\",\"Resource\":\"*\"}]}"},"responseElements":{"policyVersion":{"versionId":"v2","isDefaultVersion":true}}`, admin),
		rec("p3", "00:02", "iam", "DeletePolicyVersion", cli, `"requestParameters":{"policyArn":"`+policy+`","versionId":"v1"},"responseElements":null`, admin),
		rec("u1", "01:00", "iam", "CreateUser", "console.amazonaws.com", `"requestParameters":{"userName":"example-user"},"responseElements":{"user":{"path":"/","userName":"example-user","arn":"arn:aws:iam::111111111111:user/example-user"}}`, admin),
		rec("u2", "01:01", "iam", "CreateLoginProfile", "console.amazonaws.com", `"requestParameters":{"userName":"example-user","passwordResetRequired":false},"responseElements":null`, admin),
		rec("u3", "01:02", "iam", "UpdateLoginProfile", "console.amazonaws.com", `"requestParameters":{"userName":"example-user"},"responseElements":null`, admin),
		rec("u4", "01:03", "iam", "UpdateLoginProfile", cli, `"errorCode":"AccessDenied","errorMessage":"User: arn:aws:iam::111111111111:user/example-other is not authorized to perform: iam:UpdateLoginProfile on resource: user example-user","requestParameters":null,"responseElements":null`, other),
		rec("u5", "01:04", "iam", "DeleteLoginProfile", "console.amazonaws.com", `"requestParameters":{"userName":"example-user"},"responseElements":null`, admin),
		rec("u6", "01:05", "iam", "DeleteLoginProfile", "console.amazonaws.com", `"errorCode":"NoSuchEntityException","errorMessage":"Cannot find Login Profile for User example-user","requestParameters":{"userName":"example-user"},"responseElements":null`, admin),
		rec("u7", "01:05", "iam", "DeleteUser", "console.amazonaws.com", `"requestParameters":{"userName":"example-user"},"responseElements":null`, admin),
		rec("b1", "02:00", "s3", "CreateBucket", cli, `"requestParameters":{"bucketName":"example-logs"},"responseElements":null`, admin),
		rec("b2", "02:01", "s3", "PutBucketAcl", "[S3Console/0.4]", `"requestParameters":{"bucketName":"example-logs",`+acl("http://acs.amazonaws.com/groups/s3/LogDelivery")+`},"responseElements":null`, admin),
		rec("b3", "02:02", "s3", "PutBucketAcl", "[S3Console/0.4, aws-internal/3 aws-sdk-java/1.11.0 Linux/4.9 OpenJDK_64-Bit_Server_VM/25.0 java/1.8.0]", `"requestParameters":{"bucketName":"example-logs",`+acl("http://acs.amazonaws.com/groups/global/AllUsers")+`},"responseElements":null`, admin),
		rec("b4", "02:03", "s3", "DeleteBucket", "[S3Console/0.4]", `"errorCode":"AccessDenied","errorMessage":"Access Denied","requestParameters":{"bucketName":"example-logs"},"responseElements":null`, other),
	}
	if err := os.WriteFile(in, []byte(strings.Join(recs, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", "off", "--in", in, "--window-from", "2017-02-19T00:00:00Z", "--window-to", "2017-02-21T00:00:00Z"); r.code != 0 {
		t.Fatalf("ingest %s", r.stderr)
	}
	for _, entity := range []string{policy, "arn:aws:iam::111111111111:user/example-user", "arn:aws:s3:::example-logs"} {
		name := "older-" + strings.NewReplacer(":", "_", "/", "_").Replace(entity)
		r := sc(t, "timeline", "show", "--state", state, "--telemetry", "off", "--entity", entity, "--all", "-v")
		if r.code != 0 {
			t.Fatalf("show %s: %s", entity, r.stderr)
		}
		golden(t, name+".verbose.txt", stableRules(t, strings.ReplaceAll(r.stdout, dir, "<tmp>")))
	}
}
