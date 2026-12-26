package normalize

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/secret"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

var observed = time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)

func newN(tel *telemetry.Ingest) *Normalizer {
	return &Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill, Tel: tel, Hinter: secret.NewHinter([]byte("test-key-0123456789"))}
}

type expected struct {
	Write bool `json:"write"`
	Actor struct {
		Kind string `json:"kind"`
	} `json:"actor"`
}

// The hand-written fixtures say which records are writes. Every write must
// make rows and every non-write none, so the rule set neither drops a change
// nor turns a read or sign-in into one.
func TestFixturesWriteMatchesRows(t *testing.T) {
	paths, _ := filepath.Glob("../../fixtures/cloudtrail/*.json")
	n := 0
	for _, p := range paths {
		if strings.HasSuffix(p, ".expected.json") {
			continue
		}
		n++
		rec := mustRecord(t, p)
		var exp expected
		b, err := os.ReadFile(strings.TrimSuffix(p, ".json") + ".expected.json")
		if err != nil || json.Unmarshal(b, &exp) != nil {
			t.Fatalf("%s: sidecar: %v", p, err)
		}
		tel := telemetry.NewIngest(observed)
		rows, res := newN(tel).Normalize(rec, p, observed)
		if exp.Write != (len(rows) > 0) {
			t.Errorf("%s: write=%v but %d rows (result %d)", filepath.Base(p), exp.Write, len(rows), res)
		}
		if res == Unclassified || res == NoRule {
			t.Errorf("%s: %s is not in the rule set", filepath.Base(p), rec.EventName)
		}
		for _, r := range rows {
			if r.Source != timeline.SourceCloudTrail || r.SourceTenant != rec.RecipientAccountID || r.SourceEventID != rec.EventID ||
				r.NormalizerVersion == "" || !keyed(r) || r.Actor.SourceIdentity == "" {
				t.Errorf("%s: incomplete row %+v", filepath.Base(p), r)
			}
		}
	}
	if n != 24 {
		t.Errorf("read %d fixtures, want 24", n)
	}
}

// keyed reports whether a row's entity key fits its subject: aws:<ARN>, or
// aws:<access key id> for an access key, which has no ARN.
func keyed(r timeline.Row) bool {
	if r.EntityType == "iam_access_key" {
		return r.EntityKey == "aws:"+r.Subject
	}
	return strings.HasPrefix(r.EntityKey, "aws:arn:")
}

func mustRecord(t *testing.T, path string) *cloudtrail.Record {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := cloudtrail.Parse(b)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return r
}

func parse(t *testing.T, s string) *cloudtrail.Record {
	t.Helper()
	r, err := cloudtrail.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

const head = `"eventVersion":"1.10","eventID":"e-1","eventTime":"2026-10-25T00:00:00Z","awsRegion":"us-east-1","recipientAccountId":"111111111111"`

func TestResults(t *testing.T) {
	tel := telemetry.NewIngest(observed)
	n := newN(tel)
	cases := []struct {
		rec  string
		want Result
		rows int
	}{
		{`{` + head + `,"eventSource":"s3.amazonaws.com","eventName":"GetBucketAcl","readOnly":true}`, ReadOnly, 0},
		{`{` + head + `,"eventSource":"s3.amazonaws.com","eventName":"PutBucketReplication","readOnly":false}`, NoRule, 1},
		// Older records have no readOnly flag: a read name prefix makes a read,
		// any other name stays unclassified, counted as flag-less.
		{`{` + head + `,"eventSource":"ec2.amazonaws.com","eventName":"DescribeSnapshots"}`, ReadOnly, 0},
		{`{` + head + `,"eventSource":"ec2.amazonaws.com","eventName":"CreateDefaultVpc"}`, Unclassified, 0},
		{`{` + head + `,"eventSource":"signin.amazonaws.com","eventName":"ConsoleLogin"}`, NotChange, 0},
		{`{` + head + `,"eventSource":"s3.amazonaws.com","eventName":"PutBucketPolicy","errorCode":"AccessDenied","requestParameters":{"bucketName":"b","bucketPolicy":{}}}`, Change, 1},
		{`{` + head + `,"eventSource":"s3.amazonaws.com","eventName":"PutBucketPolicy","requestParameters":{}}`, Change, 0},
		{`{` + head + `,"eventSource":"iam.amazonaws.com","eventName":"CreatePolicyVersion","requestParameters":{"policyArn":"arn:aws:iam::111111111111:policy/*"}}`, Change, 0},
		{`{` + head + `,"eventSource":"ec2.amazonaws.com","eventName":"ModifyInstanceAttribute","requestParameters":{"instanceId":"i-1"}}`, Change, 1},
		{`{` + head + `,"eventSource":"ec2.amazonaws.com","eventName":"CreateTags","requestParameters":{"resourcesSet":{"items":[{"resourceId":"i-1"},{"resourceId":"i-1"}]},"tagSet":{}}}`, Change, 1},
	}
	for i, c := range cases {
		rows, res := n.Normalize(parse(t, c.rec), "ref", observed)
		if res != c.want || len(rows) != c.rows {
			t.Errorf("case %d: result %d rows %d, want %d rows %d", i, res, len(rows), c.want, c.rows)
		}
	}
	if tel.EventsReadOnly.Load() != 2 || tel.EventsReadOnlyInferred.Load() != 1 || tel.EventsUnclassified.Load() != 2 ||
		tel.EventsUnclassifiedReadOnlyUnknown.Load() != 1 || tel.EventsNotChange.Load() != 1 ||
		tel.EventsSubjectError.Load() != 2 || tel.RowsFailedOutcome.Load() != 1 || tel.RowsAfterUnknown.Load() != 2 || tel.EventsNoRule.Load() != 1 {
		t.Errorf("counters: %+v", telemetry.Summarize(telemetry.Run{}, observed, "", "", "", tel, nil).Ingest)
	}
	// The whole-entity path: ModifyInstanceAttribute says only that the instance changed.
	rows, _ := n.Normalize(parse(t, cases[8].rec), "ref", observed)
	if rows[0].Changed[0].Path != timeline.AnyPath || rows[0].Changed[0].AfterKnown {
		t.Errorf("ModifyInstanceAttribute changed %+v", rows[0].Changed)
	}
	failed, _ := n.Normalize(parse(t, cases[5].rec), "ref", observed)
	if failed[0].Outcome != timeline.OutcomeFailure || failed[0].ErrorCode != "AccessDenied" {
		t.Errorf("failed call: %+v", failed[0])
	}
	// Telemetry off: nil counters must not panic.
	for _, c := range cases {
		newN(nil).Normalize(parse(t, c.rec), "ref", observed)
	}
}

func TestActorOf(t *testing.T) {
	cases := map[string]struct {
		ui       string
		top      string
		kind     int
		asserted string
		evidence int
	}{
		"identity center": {`{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_A_1/kwame@example.com","onBehalfOf":{"userId":"u-1","identityStoreArn":"arn:aws:identitystore::111111111111:identitystore/d-1"},"sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_A_1"}}}`, `,"sessionCredentialFromConsole":"true"`, telemetry.EvidenceIdentityCenter, "kwame@example.com", 4},
		"session name":    {`{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/support-ops/hana@example.com"}`, "", telemetry.EvidenceSessionName, "hana@example.com", 0},
		"root":            {`{"type":"Root","arn":"arn:aws:iam::111111111111:root"}`, "", telemetry.EvidenceRoot, "", 0},
		"service":         {`{"type":"AWSService","invokedBy":"config.amazonaws.com"}`, "", telemetry.EvidenceService, "", 0},
		"service role":    {`{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/AWSServiceRoleForAutoScaling/x","sessionContext":{"sessionIssuer":{"arn":"arn:aws:iam::111111111111:role/aws-service-role/autoscaling.amazonaws.com/AWSServiceRoleForAutoScaling"}}}`, "", telemetry.EvidenceService, "x", 1},
		"iam user":        {`{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/u"}`, "", telemetry.EvidenceIAMUser, "", 0},
		"nothing":         {`{}`, "", telemetry.EvidenceOther, "", 0},
	}
	for name, c := range cases {
		rec := parse(t, `{`+head+`,"eventSource":"s","eventName":"n","userIdentity":`+c.ui+c.top+`}`)
		a, kind := ActorOf(rec)
		if kind != c.kind || a.AssertedIdentity != c.asserted || len(a.Evidence) != c.evidence {
			t.Errorf("%s: kind %d asserted %q evidence %v", name, kind, a.AssertedIdentity, a.Evidence)
		}
		if name == "service" && a.SourceIdentity != "config.amazonaws.com" {
			t.Errorf("service identity %q", a.SourceIdentity)
		}
	}
}

// Only a version created with setAsDefault=true, or made default later with
// SetDefaultPolicyVersion, changes what the policy grants.
func TestPolicyVersions(t *testing.T) {
	n := newN(nil)
	const pol = `"policyArn":"arn:aws:iam::111111111111:policy/app-read"`
	paths := func(rec string) map[string]timeline.Changed {
		rows, res := n.Normalize(parse(t, `{`+head+`,"eventSource":"iam.amazonaws.com",`+rec+`}`), "ref", observed)
		if res != Change || len(rows) != 1 || rows[0].Subject != "arn:aws:iam::111111111111:policy/app-read" {
			t.Fatalf("%s: %v %+v", rec, res, rows)
		}
		out := map[string]timeline.Changed{}
		for _, c := range rows[0].Changed {
			out[c.Path] = c
		}
		return out
	}
	create := func(setAsDefault string) string {
		return `"eventName":"CreatePolicyVersion","requestParameters":{` + pol + `,"policyDocument":"{\"Version\":\"2012-10-17\"}"` + setAsDefault +
			`},"responseElements":{"policyVersion":{"versionId":"v3","isDefaultVersion":false}}`
	}
	for name, sad := range map[string]string{"absent": "", "false": `,"setAsDefault":false`} {
		got := paths(create(sad))
		if _, ok := got["policyDocument"]; ok {
			t.Errorf("setAsDefault %s: a non-default version changed policyDocument: %+v", name, got)
		}
		if v := got["policyVersions"]; v.Op != timeline.OpAdd || string(v.After) != `"v3"` {
			t.Errorf("setAsDefault %s: versions %+v", name, v)
		}
	}
	got := paths(create(`,"setAsDefault":true`))
	if d := got["policyDocument"]; !d.AfterKnown || string(got["defaultVersionId"].After) != `"v3"` {
		t.Errorf("setAsDefault true: %+v", got)
	}
	got = paths(`"eventName":"SetDefaultPolicyVersion","requestParameters":{` + pol + `,"versionId":"v2"}`)
	if d, ok := got["policyDocument"]; !ok || d.AfterKnown || string(got["defaultVersionId"].After) != `"v2"` {
		t.Errorf("SetDefaultPolicyVersion: %+v", got)
	}
	got = paths(`"eventName":"DeletePolicyVersion","requestParameters":{` + pol + `,"versionId":"v1"}`)
	if v := got["policyVersions"]; v.Op != timeline.OpRemove || string(v.After) != `"v1"` || len(got) != 1 {
		t.Errorf("DeletePolicyVersion: %+v", got)
	}
}

// A failed create whose subject is only in the response (RunInstances,
// CreateSecurityGroup) has no subject and so no row. That is expected, not a
// rule error, and is counted on its own.
func TestFailedCreateWithoutSubject(t *testing.T) {
	tel := telemetry.NewIngest(observed)
	rows, res := newN(tel).Normalize(parse(t, `{`+head+`,"eventSource":"ec2.amazonaws.com","eventName":"RunInstances","errorCode":"Client.UnauthorizedOperation","requestParameters":{"instanceType":"t3.micro"},"responseElements":null}`), "ref", observed)
	if res != Change || len(rows) != 0 {
		t.Fatalf("%v %+v", res, rows)
	}
	if tel.EventsFailedNoSubject.Load() != 1 || tel.EventsSubjectError.Load() != 0 {
		t.Errorf("failed no subject %d, subject errors %d", tel.EventsFailedNoSubject.Load(), tel.EventsSubjectError.Load())
	}
}

// Key pairs are named by key pair id when the event carries one. Events
// without an id (a failed call has no response; responses from before AWS
// returned keyPairId have none) are named by key name, so the row is kept:
// a burst of failed attempts must stay visible.
func TestKeyPairs(t *testing.T) {
	const (
		byID   = "arn:aws:ec2:us-east-1:111111111111:key-pair/key-0123456789abcdef0"
		byName = "arn:aws:ec2:us-east-1:111111111111:key-pair/example-key"
	)
	cases := []struct {
		name, body      string
		subject, action string
		outcome         timeline.Outcome
	}{
		{"CreateKeyPair", `"requestParameters":{"keyName":"example-key"},"responseElements":{"keyName":"example-key","keyPairId":"key-0123456789abcdef0","keyFingerprint":"aa:bb"}`,
			byID, "create", timeline.OutcomeSuccess},
		{"DeleteKeyPair", `"requestParameters":{"keyPairId":"key-0123456789abcdef0"}`, byID, "delete", timeline.OutcomeSuccess},
		// An old-style response without keyPairId.
		{"CreateKeyPair", `"requestParameters":{"keyName":"example-key"},"responseElements":{"keyName":"example-key","keyFingerprint":"aa:bb"}`,
			byName, "create", timeline.OutcomeSuccess},
		// Failed calls have no response.
		{"CreateKeyPair", `"errorCode":"Client.UnauthorizedOperation","requestParameters":{"keyName":"example-key"},"responseElements":null`,
			byName, "create", timeline.OutcomeFailure},
		{"ImportKeyPair", `"errorCode":"Client.InvalidKeyPair.Duplicate","requestParameters":{"keyName":"example-key","publicKeyMaterial":"ssh-ed25519 AAAA"},"responseElements":null`,
			byName, "create", timeline.OutcomeFailure},
		{"DeleteKeyPair", `"errorCode":"Client.UnauthorizedOperation","requestParameters":{"keyName":"example-key"},"responseElements":null`,
			byName, "delete", timeline.OutcomeFailure},
	}
	tel := telemetry.NewIngest(observed)
	n := newN(tel)
	for i, c := range cases {
		rows, res := n.Normalize(parse(t, `{`+head+`,"eventSource":"ec2.amazonaws.com","eventName":"`+c.name+`",`+c.body+`}`), "ref", observed)
		if res != Change || len(rows) != 1 {
			t.Errorf("case %d %s: result %v, rows %+v", i, c.name, res, rows)
			continue
		}
		if r := rows[0]; r.Subject != c.subject || r.Action != c.action || r.Outcome != c.outcome || r.EntityType != "ec2_key_pair" {
			t.Errorf("case %d %s: got %s %s %s %s; want %s %s %s", i, c.name, r.Subject, r.EntityType, r.Action, r.Outcome, c.subject, c.action, c.outcome)
		}
	}
	if tel.EventsSubjectError.Load() != 0 || tel.EventsFailedNoSubject.Load() != 0 {
		t.Errorf("subject errors %d, failed no subject %d", tel.EventsSubjectError.Load(), tel.EventsFailedNoSubject.Load())
	}
}

// CloudFormation stacks: the subject is the stack id ARN, which CreateStack
// and UpdateStack return and later calls may pass as stackName.
func TestCloudFormationStacks(t *testing.T) {
	const id = "arn:aws:cloudformation:us-east-1:111111111111:stack/example-stack/0a1b2c3d-1111-4222-8333-444455556666"
	n := newN(nil)
	for _, c := range []struct {
		rec, action string
		paths       []string
	}{
		{`"eventName":"CreateStack","requestParameters":{"stackName":"example-stack","templateURL":"https://example.com/t.yaml"},"responseElements":{"stackId":"` + id + `"}`, "create", nil},
		{`"eventName":"UpdateStack","requestParameters":{"stackName":"` + id + `","templateURL":"https://example.com/t2.yaml"},"responseElements":{"stackId":"` + id + `"}`, "update", []string{"*"}},
		{`"eventName":"UpdateStack","requestParameters":{"stackName":"example-stack"},"responseElements":{"stackId":"` + id + `"}`, "update", []string{"*"}},
		{`"eventName":"SetStackPolicy","requestParameters":{"stackName":"` + id + `","stackPolicyBody":"{}"},"responseElements":null`, "update", []string{"stackPolicy"}},
		{`"eventName":"DeleteStack","requestParameters":{"stackName":"` + id + `"},"responseElements":null`, "delete", nil},
	} {
		rows, res := n.Normalize(parse(t, `{`+head+`,"eventSource":"cloudformation.amazonaws.com",`+c.rec+`}`), "ref", observed)
		if res != Change || len(rows) != 1 || rows[0].Subject != id || rows[0].Action != c.action || rows[0].EntityType != "cloudformation_stack" {
			t.Fatalf("%s: %v %+v", c.rec[:30], res, rows)
		}
		var got []string
		for _, ch := range rows[0].Changed {
			got = append(got, ch.Path)
		}
		if strings.Join(got, ",") != strings.Join(c.paths, ",") {
			t.Errorf("%s: paths %v, want %v", c.rec[:30], got, c.paths)
		}
	}
}

// Each call the rule set lists makes the rows it says, and no row ever
// carries a secret the record holds (a private key, a password).
func TestMoreCalls(t *testing.T) {
	const (
		acct   = "111111111111"
		user   = "arn:aws:iam::" + acct + ":user/example-user"
		group  = "arn:aws:iam::" + acct + ":group/example-group"
		policy = "arn:aws:iam::" + acct + ":policy/example-policy"
		mfa    = "arn:aws:iam::" + acct + ":mfa/example-user"
		bucket = "arn:aws:s3:::example-bucket"
		snap   = "arn:aws:ec2:us-east-1:" + acct + ":snapshot/snap-0123456789abcdef0"
		key    = "arn:aws:ec2:us-east-1:" + acct + ":key-pair/key-0123456789abcdef0"
		fn     = "arn:aws:lambda:us-east-1:" + acct + ":function:example-fn"
		secret = "EXAMPLE-SECRET-MUST-NOT-APPEAR"
	)
	type want struct {
		subject, entityType, action string
		paths                       string // path:op:after, ...
	}
	cases := []struct {
		source, name, body string
		want               []want
	}{
		// A canned ACL given with the create is the bucket's ACL; without one
		// the create sets no ACL change (the default is documented instead).
		{"s3", "CreateBucket", `"requestParameters":{"bucketName":"example-bucket","x-amz-acl":["public-read"]}`,
			[]want{{bucket, "s3_bucket", "create", `AccessControlPolicy::["public-read"]`}}},
		{"s3", "CreateBucket", `"requestParameters":{"bucketName":"example-bucket"}`, []want{{bucket, "s3_bucket", "create", ""}}},
		{"iam", "CreatePolicy", `"requestParameters":{"policyName":"example-policy","policyDocument":"{}"},"responseElements":{"policy":{"arn":"` + policy + `","defaultVersionId":"v1"}}`,
			[]want{{policy, "iam_policy", "create", `policyDocument::"{}",defaultVersionId::"v1",policyVersions:add:"v1"`}}},
		// A failed create has no response: no version is added.
		{"iam", "CreatePolicy", `"errorCode":"LimitExceededException","requestParameters":{"policyName":"example-policy","policyDocument":"{}"}`,
			[]want{{policy, "iam_policy", "create", `policyDocument::"{}",defaultVersionId::?`}}},
		{"iam", "DeletePolicy", `"requestParameters":{"policyArn":"` + policy + `"}`, []want{{policy, "iam_policy", "delete", ""}}},
		{"iam", "CreateLoginProfile", `"requestParameters":{"userName":"example-user","password":"` + secret + `","passwordResetRequired":true}`,
			[]want{{user, "iam_user", "update", `loginProfile::true,passwordResetRequired::true`}}},
		{"iam", "UpdateLoginProfile", `"requestParameters":{"userName":"example-user","password":"` + secret + `"}`,
			[]want{{user, "iam_user", "update", `loginProfile/credential::?`}}},
		{"iam", "DeleteLoginProfile", `"requestParameters":{"userName":"example-user"}`, []want{{user, "iam_user", "update", `loginProfile::false`}}},
		{"iam", "UpdateAccessKey", `"requestParameters":{"userName":"example-user","accessKeyId":"AKIAEXAMPLEUSER00001","status":"Inactive"}`,
			[]want{{"AKIAEXAMPLEUSER00001", "iam_access_key", "update", `status::"Inactive"`}}},
		{"iam", "CreateVirtualMFADevice", `"requestParameters":{"virtualMFADeviceName":"example-user"},"responseElements":{"virtualMFADevice":{"serialNumber":"` + mfa + `","base32StringSeed":"` + secret + `"}}`,
			[]want{{mfa, "iam_mfa_device", "create", ""}}},
		{"iam", "DeleteVirtualMFADevice", `"requestParameters":{"serialNumber":"` + mfa + `"}`, []want{{mfa, "iam_mfa_device", "delete", ""}}},
		{"iam", "EnableMFADevice", `"requestParameters":{"userName":"example-user","serialNumber":"` + mfa + `","authenticationCode1":"` + secret + `"}`,
			[]want{{user, "iam_user", "update", `mfaDevices:add:"` + mfa + `"`}}},
		{"iam", "DeactivateMFADevice", `"requestParameters":{"userName":"example-user","serialNumber":"` + mfa + `"}`,
			[]want{{user, "iam_user", "update", `mfaDevices:remove:"` + mfa + `"`}}},
		{"iam", "PutUserPolicy", `"requestParameters":{"userName":"example-user","policyName":"p","policyDocument":"{}"}`,
			[]want{{user, "iam_user", "update", `inlinePolicies/p::"{}"`}}},
		{"iam", "DeleteUserPolicy", `"requestParameters":{"userName":"example-user","policyName":"p"}`, []want{{user, "iam_user", "update", `inlinePolicies/p::null`}}},
		{"iam", "CreateGroup", `"requestParameters":{"groupName":"example-group"}`, []want{{group, "iam_group", "create", ""}}},
		{"iam", "DeleteGroup", `"requestParameters":{"groupName":"example-group"}`, []want{{group, "iam_group", "delete", ""}}},
		{"iam", "PutGroupPolicy", `"requestParameters":{"groupName":"example-group","policyName":"p","policyDocument":"{}"}`,
			[]want{{group, "iam_group", "update", `inlinePolicies/p::"{}"`}}},
		{"iam", "DeleteGroupPolicy", `"requestParameters":{"groupName":"example-group","policyName":"p"}`, []want{{group, "iam_group", "update", `inlinePolicies/p::null`}}},
		{"iam", "AttachGroupPolicy", `"requestParameters":{"groupName":"example-group","policyArn":"` + policy + `"}`,
			[]want{{group, "iam_group", "update", `attachedPolicies:add:"` + policy + `"`}}},
		{"iam", "DetachGroupPolicy", `"requestParameters":{"groupName":"example-group","policyArn":"` + policy + `"}`,
			[]want{{group, "iam_group", "update", `attachedPolicies:remove:"` + policy + `"`}}},
		{"s3", "PutBucketWebsite", `"requestParameters":{"bucketName":"example-bucket","WebsiteConfiguration":{"IndexDocument":{"Suffix":"index.html"}}}`,
			[]want{{bucket, "s3_bucket", "update", `WebsiteConfiguration::{"IndexDocument":{"Suffix":"index.html"}}`}}},
		{"s3", "DeleteBucketWebsite", `"requestParameters":{"bucketName":"example-bucket"}`, []want{{bucket, "s3_bucket", "update", `WebsiteConfiguration::null`}}},
		{"s3", "PutBucketCors", `"requestParameters":{"bucketName":"example-bucket","CORSConfiguration":{}}`, []want{{bucket, "s3_bucket", "update", `CORSConfiguration::{}`}}},
		{"s3", "DeleteBucketCors", `"requestParameters":{"bucketName":"example-bucket"}`, []want{{bucket, "s3_bucket", "update", `CORSConfiguration::null`}}},
		{"s3", "PutBucketNotification", `"requestParameters":{"bucketName":"example-bucket","NotificationConfiguration":{}}`,
			[]want{{bucket, "s3_bucket", "update", `NotificationConfiguration::{}`}}},
		{"s3", "PutBucketNotificationConfiguration", `"requestParameters":{"bucketName":"example-bucket","NotificationConfiguration":{}}`,
			[]want{{bucket, "s3_bucket", "update", `NotificationConfiguration::{}`}}},
		{"ec2", "CreateSnapshot", `"requestParameters":{"volumeId":"vol-1"},"responseElements":{"snapshotId":"snap-0123456789abcdef0"}`,
			[]want{{snap, "ec2_snapshot", "create", ""}}},
		{"ec2", "DeleteSnapshot", `"requestParameters":{"snapshotId":"snap-0123456789abcdef0"}`, []want{{snap, "ec2_snapshot", "delete", ""}}},
		{"ec2", "ModifySnapshotAttribute", `"requestParameters":{"snapshotId":"snap-0123456789abcdef0","attributeType":"CREATE_VOLUME_PERMISSION","createVolumePermission":{"add":{"items":[{"group":"all"}]}}}`,
			[]want{{snap, "ec2_snapshot", "update", `createVolumePermission:add:[{"group":"all"}]`}}},
		{"ec2", "ModifySnapshotAttribute", `"requestParameters":{"snapshotId":"snap-0123456789abcdef0","createVolumePermission":{"remove":{"items":[{"userId":"222222222222"}]}}}`,
			[]want{{snap, "ec2_snapshot", "update", `createVolumePermission:remove:[{"userId":"222222222222"}]`}}},
		{"ec2", "CreateKeyPair", `"requestParameters":{"keyName":"example-key"},"responseElements":{"keyName":"example-key","keyPairId":"key-0123456789abcdef0","keyFingerprint":"aa:bb","keyMaterial":"` + secret + `"}`,
			[]want{{key, "ec2_key_pair", "create", `keyName::"example-key",fingerprint::"aa:bb"`}}},
		{"ec2", "ImportKeyPair", `"requestParameters":{"keyName":"example-key","publicKeyMaterial":"ssh-ed25519 AAAA"},"responseElements":{"keyPairId":"key-0123456789abcdef0","keyFingerprint":"cc:dd"}`,
			[]want{{key, "ec2_key_pair", "create", `keyName::"example-key",fingerprint::"cc:dd"`}}},
		{"ec2", "DeleteKeyPair", `"requestParameters":{"keyPairId":"key-0123456789abcdef0"}`, []want{{key, "ec2_key_pair", "delete", ""}}},
		{"ec2", "DeleteKeyPair", `"requestParameters":{"keyName":"example-key"},"responseElements":{"keyPairId":"key-0123456789abcdef0"}`, []want{{key, "ec2_key_pair", "delete", ""}}},
		// Tags on an instance land on the instance's own timeline type.
		{"ec2", "CreateTags", `"requestParameters":{"resourcesSet":{"items":[{"resourceId":"i-0abc"},{"resourceId":"vol-0abc"}]},"tagSet":{"items":[{"key":"k"}]}}`,
			[]want{{"arn:aws:ec2:us-east-1:" + acct + ":instance/i-0abc", "ec2_instance", "update", `tags:add:{"items":[{"key":"k"}]}`},
				{"arn:aws:ec2:us-east-1:" + acct + ":volume/vol-0abc", "ec2_volume", "update", `tags:add:{"items":[{"key":"k"}]}`}}},
		// Lambda logs names with an API version; the rule is listed by the base name.
		{"lambda", "CreateFunction20150331", `"requestParameters":{"functionName":"example-fn","role":"arn:aws:iam::` + acct + `:role/r","runtime":"python3.12","environment":{"variables":{"K":"` + secret + `"}}}`,
			[]want{{fn, "lambda_function", "create", `role::"arn:aws:iam::` + acct + `:role/r",runtime::"python3.12"`}}},
		{"lambda", "DeleteFunction20150331", `"requestParameters":{"functionName":"example-fn"}`, []want{{fn, "lambda_function", "delete", ""}}},
		{"lambda", "DeleteFunction20150331", `"requestParameters":{"functionName":"example-fn","qualifier":"3"}`,
			[]want{{fn, "lambda_function", "update", `versions:remove:"3"`}}},
		{"lambda", "PublishVersion20150331", `"requestParameters":{"functionName":"example-fn"},"responseElements":{"version":"4"}`,
			[]want{{fn, "lambda_function", "update", `versions:add:"4"`}}},
		{"lambda", "AddPermission20150331v2", `"requestParameters":{"functionName":"example-fn","statementId":"s1"},"responseElements":{"statement":"{}"}`,
			[]want{{fn, "lambda_function", "update", `resourcePolicy/s1::"{}"`}}},
		{"lambda", "RemovePermission20150331v2", `"requestParameters":{"functionName":"example-fn","statementId":"s1"}`,
			[]want{{fn, "lambda_function", "update", `resourcePolicy/s1::null`}}},
		{"lambda", "UpdateFunctionCode20150331v2", `"requestParameters":{"functionName":"example-fn"}`, []want{{fn, "lambda_function", "update", `code::?`}}},
	}
	n := newN(nil)
	for _, c := range cases {
		rec := `{` + head + `,"eventSource":"` + c.source + `.amazonaws.com","eventName":"` + c.name + `",` + c.body + `}`
		rows, res := n.Normalize(parse(t, rec), "ref", observed)
		if res != Change || len(rows) != len(c.want) {
			t.Errorf("%s: result %v, %d rows, want %d", c.name, res, len(rows), len(c.want))
			continue
		}
		for i, w := range c.want {
			r := rows[i]
			var paths []string
			for _, ch := range r.Changed {
				after := "?"
				if ch.AfterKnown {
					after = string(ch.After)
				}
				paths = append(paths, ch.Path+":"+ch.Op+":"+after)
			}
			got := want{r.Subject, r.EntityType, r.Action, strings.Join(paths, ",")}
			if got != w {
				t.Errorf("%s row %d:\n got %+v\nwant %+v", c.name, i, got, w)
			}
			if b, _ := json.Marshal(r); strings.Contains(string(b), secret) {
				t.Errorf("%s: a row holds the secret: %s", c.name, b)
			}
		}
	}
}

// Lag is the pipeline's delay, so only live rows go into the histogram: a
// backfill row's lag is the age of the file.
func TestLagLiveOnly(t *testing.T) {
	rec := `{` + head + `,"eventSource":"s3.amazonaws.com","eventName":"PutBucketPolicy","requestParameters":{"bucketName":"b","bucketPolicy":{}}}`
	for mode, want := range map[timeline.Mode]int{timeline.ModeBackfill: 0, timeline.ModeLive: 1} {
		tel := telemetry.NewIngest(observed)
		n := &Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: mode, Tel: tel}
		n.Normalize(parse(t, rec), "ref", observed)
		got := 0
		for _, v := range telemetry.Summarize(telemetry.Run{}, observed, "", "", "", tel, nil).LagSeconds {
			got += int(v)
		}
		if got != want {
			t.Errorf("%s: %d rows in the lag histogram, want %d", mode, got, want)
		}
	}
}

// Secret values are counted as hinted or as not in the log, and the row
// holds the hint only. The rule set and record are synthetic.
func TestSecretTelemetry(t *testing.T) {
	const raw = "EXAMPLE-SECRET-0123456789-abcdef"
	rs, err := rules.Load([]byte(`{"source":"aws.cloudtrail","version":1,"secret_fields":["password"],
		"secret_hint":{"edges_min_len":20,"last_only_min_len":12,"chars":4,"not_in_log_markers":["HIDDEN_DUE_TO_SECURITY_REASONS"]},
		"entity_types":{"iam_user":{"streams":["management"]}},
		"events":[{"event_source":"iam.amazonaws.com","event_name":"UpdateLoginProfile","change":true,"action":"update","rows":[{"entity_type":"iam_user",
			"subject":{"template":"arn:{partition}:iam::{recipientAccountId}:user/{requestParameters.userName}"},
			"changes":[{"path":"password","after":"requestParameters.password"}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	tel := telemetry.NewIngest(observed)
	n := &Normalizer{Rules: rs, Org: "o", Mode: timeline.ModeBackfill, Tel: tel, Hinter: secret.NewHinter([]byte("test-key-0123456789"))}
	for i, pw := range []string{raw, "HIDDEN_DUE_TO_SECURITY_REASONS"} {
		rec := `{"eventVersion":"1.10","eventID":"e` + string(rune('0'+i)) + `","eventTime":"2026-10-25T00:00:00Z","eventSource":"iam.amazonaws.com","eventName":"UpdateLoginProfile","awsRegion":"us-east-1","recipientAccountId":"111111111111","userIdentity":{"type":"Root","arn":"arn:aws:iam::111111111111:root"},"requestParameters":{"userName":"example-user","password":"` + pw + `"}}`
		rows, res := n.Normalize(parse(t, rec), "ref", observed)
		if res != Change || len(rows) != 1 {
			t.Fatalf("%d: %v %d rows", i, res, len(rows))
		}
		if b, _ := json.Marshal(rows[0]); strings.Contains(string(b), raw) {
			t.Errorf("a row holds the secret: %s", b)
		}
	}
	if tel.SecretsHinted.Load() != 1 || tel.SecretsNotInLog.Load() != 1 || tel.RowsAfterUnknown.Load() != 1 {
		t.Errorf("hinted %d, not in log %d, after unknown %d", tel.SecretsHinted.Load(), tel.SecretsNotInLog.Load(), tel.RowsAfterUnknown.Load())
	}
}

// TestConsoleSignalS3 covers S3 records, which never carry
// sessionCredentialFromConsole: the console referrer and the bracketed
// browser user agent mark a console call; the CLI has neither.
func TestConsoleSignalS3(t *testing.T) {
	ref := func(r string) map[string]any { return map[string]any{"referrer": r} }
	cases := []struct {
		name, source, ua string
		extra            map[string]any
		want             string
	}{
		{"regional console referrer", "s3.amazonaws.com", "[Mozilla/5.0 (X11)]", ref("https://us-east-1.console.aws.amazon.com/"), timeline.ConsoleReferrer},
		{"global console referrer", "s3.amazonaws.com", "", ref("https://console.aws.amazon.com/s3/"), timeline.ConsoleReferrer},
		{"bracketed browser agent only", "s3.amazonaws.com", "[Mozilla/5.0 (X11)]", nil, timeline.ConsoleUserAgent},
		{"cli", "s3.amazonaws.com", "[aws-cli/2.9.19 Python/3.11.2]", map[string]any{"AuthenticationMethod": "AuthHeader"}, ""},
		{"look-alike referrer", "s3.amazonaws.com", "", ref("https://console.aws.amazon.com.example.com/"), ""},
		{"http referrer", "s3.amazonaws.com", "", ref("http://console.aws.amazon.com/"), ""},
		{"referrer outside s3", "ec2.amazonaws.com", "[Mozilla/5.0 (X11)]", ref("https://us-east-1.console.aws.amazon.com/"), ""},
	}
	for _, c := range cases {
		rec := &cloudtrail.Record{EventVersion: "1.11", EventSource: c.source, UserAgent: c.ua, AdditionalEventData: c.extra}
		if got := ConsoleSignal(rec); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// Older records show a service console by its own agent: the S3 console as
// [S3Console/0.4], alone or with the SDK it used inside the brackets, and
// other consoles as an AWS<Service>Console token. SDK and CLI agents, and
// look-alike names, are not consoles. The agents are synthetic.
func TestServiceConsoleUserAgent(t *testing.T) {
	cases := []struct {
		ua   string
		want bool
	}{
		{"[S3Console/0.4]", true},
		{"[S3Console/0.4, aws-internal/3 aws-sdk-java/1.11.0 Linux/4.9 OpenJDK_64-Bit_Server_VM/25.0 java/1.8.0]", true},
		{"S3Console/0.4", true},
		{"aws-internal/3 aws-sdk-java/1.11.0 Linux/4.9 AWSLambdaConsole/1.0", true},
		{"signin.amazonaws.com", true},
		{"[aws-sdk-java/1.11.0 Linux/4.9]", false},
		{"aws-cli/1.16.0 Python/3.7.0 Linux/4.9 botocore/1.12.0", false},
		{"Boto3/1.9.0 Python/3.7.0 Linux/4.9 Botocore/1.12.0", false},
		{"[AWSCloudTrail, aws-internal/3]", false},
		{"MyConsole/1.0 aws-sdk-go/1.44.0", false},
		{"AWSConsole/1.0", false},
		{"AWSLambda-Console/1.0", false},
		{"S3Console", false},
		{"cloudformation.amazonaws.com", false},
	}
	for _, c := range cases {
		if got := ConsoleUserAgent(c.ua); got != c.want {
			t.Errorf("%q: %v, want %v", c.ua, got, c.want)
		}
	}
	// On an older record the agent is the console signal, and on an S3
	// record at any version, since S3 records never carry
	// sessionCredentialFromConsole.
	for _, v := range []string{"1.05", "1.11"} {
		rec := &cloudtrail.Record{EventVersion: v, EventSource: "s3.amazonaws.com", UserAgent: "[S3Console/0.4]"}
		if got := ConsoleSignal(rec); got != timeline.ConsoleUserAgent {
			t.Errorf("S3 record %s: %q", v, got)
		}
	}
	rec := &cloudtrail.Record{EventVersion: "1.11", EventSource: "lambda.amazonaws.com", UserAgent: "aws-internal/3 AWSLambdaConsole/1.0"}
	if got := ConsoleSignal(rec); got != "" {
		t.Errorf("an agent on a 1.08+ record outside S3 is not read: %q", got)
	}
}

// An AccessDenied record drops requestParameters, so the rule cannot name
// the subject. The standard authorization error names it; the row keeps the
// attempt on that resource and says where the subject came from. Records
// are synthetic.
func TestDeniedSubjectFromErrorMessage(t *testing.T) {
	const caller = "User: arn:aws:iam::111111111111:user/example-attacker is not authorized to perform: "
	rec := func(source, name, msg string) string {
		return `{` + strings.Replace(head, "1.10", "1.05", 1) + `,"eventSource":"` + source + `","eventName":"` + name +
			`","errorCode":"AccessDenied","errorMessage":` + strconvQuote(msg) + `,"requestParameters":null,"responseElements":null}`
	}
	const user = "arn:aws:iam::111111111111:user/example-user"
	cases := []struct {
		name, source, event, msg string
		subject                  string // "" means no row
		paths                    string
	}{
		{"IAM short form", "iam.amazonaws.com", "UpdateLoginProfile", caller + "iam:UpdateLoginProfile on resource: user example-user", user, "loginProfile/credential"},
		{"IAM short form, newer suffix", "iam.amazonaws.com", "CreateAccessKey",
			caller + "iam:CreateAccessKey on resource: user example-user because no identity-based policy allows the iam:CreateAccessKey action", user, "accessKeys"},
		{"ARN form", "iam.amazonaws.com", "PutUserPolicy", caller + "iam:PutUserPolicy on resource: arn:aws:iam::111111111111:user/example-user", user, "*"},
		{"ARN with an IAM path is name-only", "iam.amazonaws.com", "PutUserPolicy", caller + "iam:PutUserPolicy on resource: arn:aws:iam::111111111111:user/team/example-user", user, "*"},
		{"bucket ARN", "s3.amazonaws.com", "DeleteBucket", caller + "s3:DeleteBucket on resource: arn:aws:s3:::example-bucket", "arn:aws:s3:::example-bucket", ""},
		{"explicit deny suffix", "s3.amazonaws.com", "DeleteBucket",
			caller + "s3:DeleteBucket on resource: arn:aws:s3:::example-bucket with an explicit deny in a service control policy", "arn:aws:s3:::example-bucket", ""},
		{"another action", "iam.amazonaws.com", "PutUserPolicy", caller + "iam:DeleteUser on resource: user example-user", "", ""},
		{"resource of another kind", "iam.amazonaws.com", "UpdateLoginProfile", caller + "iam:UpdateLoginProfile on resource: arn:aws:iam::111111111111:role/example-role", "", ""},
		{"another account", "iam.amazonaws.com", "PutUserPolicy", caller + "iam:PutUserPolicy on resource: arn:aws:iam::222222222222:user/example-user", "", ""},
		{"short form outside IAM", "s3.amazonaws.com", "DeleteBucket", caller + "s3:DeleteBucket on resource: bucket example-bucket", "", ""},
		{"free text", "iam.amazonaws.com", "PutUserPolicy", "The user example-user cannot be updated", "", ""},
		{"trailing text", "iam.amazonaws.com", "PutUserPolicy", caller + "iam:PutUserPolicy on resource: user example-user, please ask", "", ""},
		{"bad IAM name", "iam.amazonaws.com", "PutUserPolicy", caller + "iam:PutUserPolicy on resource: user example/user", "", ""},
	}
	for _, c := range cases {
		tel := telemetry.NewIngest(observed)
		rows, res := newN(tel).Normalize(parse(t, rec(c.source, c.event, c.msg)), "ref", observed)
		if res != Change {
			t.Fatalf("%s: %v", c.name, res)
		}
		if c.subject == "" {
			if len(rows) != 0 || tel.EventsFailedNoSubject.Load() != 1 {
				t.Errorf("%s: want no row, got %+v", c.name, rows)
			}
			continue
		}
		if len(rows) != 1 || rows[0].Subject != c.subject || rows[0].SubjectFrom != timeline.SubjectFromErrorMessage || rows[0].Succeeded() {
			t.Errorf("%s: rows %+v", c.name, rows)
			continue
		}
		var ps []string
		for _, ch := range rows[0].Changed {
			if ch.AfterKnown {
				t.Errorf("%s: a denied call's value is known: %+v", c.name, ch)
			}
			ps = append(ps, ch.Path)
		}
		if got := strings.Join(ps, ","); got != c.paths {
			t.Errorf("%s: paths %q, want %q", c.name, got, c.paths)
		}
		if tel.EventsFailedSubjectFromError.Load() != 1 || tel.EventsFailedNoSubject.Load() != 0 || tel.EventsSubjectError.Load() != 0 {
			t.Errorf("%s: counters from error %d, no subject %d, subject error %d", c.name,
				tel.EventsFailedSubjectFromError.Load(), tel.EventsFailedNoSubject.Load(), tel.EventsSubjectError.Load())
		}
	}
	// A record that names its subject keeps it: the message is not read.
	r := parse(t, `{`+head+`,"eventSource":"iam.amazonaws.com","eventName":"PutUserPolicy","errorCode":"AccessDenied","errorMessage":"`+
		caller+`iam:PutUserPolicy on resource: user other-user","requestParameters":{"userName":"example-user","policyName":"example-policy"}}`)
	if rows, _ := newN(nil).Normalize(r, "ref", observed); len(rows) != 1 || rows[0].Subject != user || rows[0].SubjectFrom != "" {
		t.Errorf("request parameters win: %+v", rows)
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// CreateAccessKey without userName is for the caller, but a denied record
// has no requestParameters at all, so the fallback cannot tell. The error
// names the user the call was for.
func TestDeniedSubjectOverridesCallerFallback(t *testing.T) {
	msg := "User: arn:aws:iam::111111111111:user/example-attacker is not authorized to perform: iam:CreateAccessKey on resource: user example-user"
	r := parse(t, `{`+head+`,"eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey","errorCode":"AccessDenied","errorMessage":"`+msg+
		`","requestParameters":null,"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/example-attacker"}}`)
	rows, _ := newN(nil).Normalize(r, "ref", observed)
	if len(rows) != 1 || rows[0].Subject != "arn:aws:iam::111111111111:user/example-user" || rows[0].SubjectFrom != timeline.SubjectFromErrorMessage {
		t.Errorf("rows %+v", rows)
	}
	// Without a message to read, the rule's fallback stands.
	r = parse(t, `{`+head+`,"eventSource":"iam.amazonaws.com","eventName":"CreateAccessKey","errorCode":"AccessDenied","errorMessage":"Access Denied",`+
		`"requestParameters":null,"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/example-attacker"}}`)
	if rows, _ := newN(nil).Normalize(r, "ref", observed); len(rows) != 1 || rows[0].Subject != "arn:aws:iam::111111111111:user/example-attacker" || rows[0].SubjectFrom != "" {
		t.Errorf("fallback rows %+v", rows)
	}
}

// An unlisted List or Describe call is a read even when AWS logs it with
// readOnly false; a listed call and other names still follow the flag.
func TestReadByName(t *testing.T) {
	tel := telemetry.NewIngest(observed)
	n := &Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill, Tel: tel}
	f := false
	rec := func(src, name string) *cloudtrail.Record {
		return &cloudtrail.Record{EventVersion: "1.11", EventID: name, EventSource: src, EventName: name, AWSRegion: "us-east-1",
			RecipientAccountID: "111111111111", ReadOnly: &f, EventTime: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)}
	}
	for _, name := range []string{"ListPermissionAssociations", "DescribeResourceShares"} {
		if _, res := n.Normalize(rec("ram.amazonaws.com", name), "r", time.Now()); res != ReadOnly {
			t.Errorf("%s: result %v, want ReadOnly", name, res)
		}
	}
	if got := tel.EventsReadOnlyByName.Load(); got != 2 {
		t.Errorf("events_read_only_by_name %d, want 2", got)
	}
	if _, res := n.Normalize(rec("ram.amazonaws.com", "CreateResourceShare"), "r", time.Now()); res == ReadOnly {
		t.Error("CreateResourceShare counted as a read")
	}
}
