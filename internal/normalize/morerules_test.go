package normalize

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Rule set 18's calls, each from a synthetic record. The SendSSHPublicKey,
// SendCommand, StartAutomationExecution, CreateGrant, CreateLaunchTemplate,
// DeleteLaunchTemplate, PutImage and UpdateFunctionCode records follow the
// request and response shapes of captured CloudTrail records of those calls
// (with synthetic values); CreateFleet follows the EC2 API reference's
// CreateFleet request in the query shape CloudTrail uses for EC2's newer
// calls, and a fleet id not found where the rule reads it falls back to a
// no-rule row.
func TestRuleSet18Rows(t *testing.T) {
	const (
		key    = "11111111-2222-3333-4444-555555555555"
		keyARN = "arn:aws:kms:us-east-1:111111111111:key/" + key
		sshKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotARealKey0000000000000000 ops@example.com"
	)
	type want struct {
		entityType, action, subject string
		changes                     map[string]string // path|op -> after JSON; "?" means after unknown
	}
	cases := []struct {
		source, name, extra string
		rows                []want
	}{
		{"ec2-instance-connect.amazonaws.com", "SendSSHPublicKey",
			`"requestParameters":{"availabilityZone":"us-east-1a","instanceId":"i-0example0000001","instanceOSUser":"ec2-user","sSHPublicKey":"` + sshKey + `"},"responseElements":{"requestId":"r-1","success":true}`,
			[]want{{"ec2_instance", "update", "arn:aws:ec2:us-east-1:111111111111:instance/i-0example0000001",
				map[string]string{"instanceConnect/osUser|": `"ec2-user"`, "instanceConnect/sshPublicKey|": "secret"}}}},
		{"ssm.amazonaws.com", "SendCommand",
			`"requestParameters":{"documentName":"AWS-RunShellScript","instanceIds":["i-0example0000001","i-0example0000002"],"interactive":false,"parameters":"HIDDEN_DUE_TO_SECURITY_REASONS"},` +
				`"responseElements":{"command":{"commandId":"11111111-aaaa-bbbb-cccc-222222222222","documentName":"AWS-RunShellScript","instanceIds":["i-0example0000001","i-0example0000002"]}}`,
			[]want{
				{"ec2_instance", "update", "arn:aws:ec2:us-east-1:111111111111:instance/i-0example0000001",
					map[string]string{"ssmCommands/11111111-aaaa-bbbb-cccc-222222222222|add": `"AWS-RunShellScript"`}},
				{"ec2_instance", "update", "arn:aws:ec2:us-east-1:111111111111:instance/i-0example0000002",
					map[string]string{"ssmCommands/11111111-aaaa-bbbb-cccc-222222222222|add": `"AWS-RunShellScript"`}},
			}},
		{"ssm.amazonaws.com", "StartAutomationExecution",
			`"requestParameters":{"documentName":"AWS-RestartEC2Instance","targetParameterName":"InstanceId","targets":[{"key":"tag:env","values":["prod"]}]},"responseElements":{"automationExecutionId":"aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb"}`,
			[]want{{"ssm_automation_execution", "create", "arn:aws:ssm:us-east-1:111111111111:automation-execution/aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb",
				map[string]string{"documentName|": `"AWS-RestartEC2Instance"`, "targetParameterName|": `"InstanceId"`, "targets|": `[{"key":"tag:env","values":["prod"]}]`}}}},
		{"kms.amazonaws.com", "CreateGrant",
			`"requestParameters":{"keyId":"` + key + `","granteePrincipal":"arn:aws:iam::111111111111:role/app","operations":["Encrypt","Decrypt"],"retiringPrincipal":"arn:aws:iam::111111111111:role/admin"},"responseElements":{"grantId":"g-1","keyId":"` + keyARN + `"}`,
			[]want{{"kms_key", "update", keyARN, map[string]string{
				"grants/g-1/granteePrincipal|":  `"arn:aws:iam::111111111111:role/app"`,
				"grants/g-1/operations|":        `["Encrypt","Decrypt"]`,
				"grants/g-1/retiringPrincipal|": `"arn:aws:iam::111111111111:role/admin"`}}}},
		{"kms.amazonaws.com", "RetireGrant", `"requestParameters":{"keyId":"` + keyARN + `","grantId":"g-1"}`,
			[]want{{"kms_key", "update", keyARN, map[string]string{"grants/g-1|": "null"}}}},
		{"kms.amazonaws.com", "RetireGrant", `"requestParameters":null,"responseElements":{"keyId":"` + keyARN + `"},"resources":[{"ARN":"` + keyARN + `","type":"AWS::KMS::Key","accountId":"111111111111"}],"additionalEventData":{"grantId":"g-2"}`,
			[]want{{"kms_key", "update", keyARN, map[string]string{"grants/g-2|": "null"}}}},
		// The shape CloudTrail logs (the KMS developer guide's RetireGrant
		// log entry): requestParameters null, the grant id in
		// additionalEventData and the key only in resources.
		{"kms.amazonaws.com", "RetireGrant",
			`"requestParameters":null,"responseElements":null,"additionalEventData":{"grantId":"g-2"},"resources":[{"accountId":"111111111111","type":"AWS::KMS::Key","ARN":"` + keyARN + `"}]`,
			[]want{{"kms_key", "update", keyARN, map[string]string{"grants/g-2|": "null"}}}},
		// A record that names the key in its request as well uses the
		// request's key and additionalEventData's grant id.
		{"kms.amazonaws.com", "RetireGrant",
			`"requestParameters":{"keyId":"` + key + `"},"additionalEventData":{"grantId":"g-3"},"resources":[{"accountId":"111111111111","type":"AWS::KMS::Key","ARN":"` + keyARN + `"}]`,
			[]want{{"kms_key", "update", keyARN, map[string]string{"grants/g-3|": "null"}}}},
		{"kms.amazonaws.com", "RevokeGrant", `"requestParameters":{"keyId":"` + key + `","grantId":"g-1"}`,
			[]want{{"kms_key", "update", keyARN, map[string]string{"grants/g-1|": "null"}}}},
		{"ec2.amazonaws.com", "CreateLaunchTemplate",
			`"requestParameters":{"CreateLaunchTemplateRequest":{"ClientToken":"c-1","LaunchTemplateData":{"ImageId":"ami-0example0000001","InstanceType":"t3.nano","IamInstanceProfile":{"Name":"app-profile"},"UserData":"<sensitiveDataRemoved>"},"LaunchTemplateName":"web"}},` +
				`"responseElements":{"CreateLaunchTemplateResponse":{"launchTemplate":{"launchTemplateId":"lt-0example0000001","launchTemplateName":"web","defaultVersionNumber":1}}}`,
			[]want{{"ec2_launch_template", "create", "arn:aws:ec2:us-east-1:111111111111:launch-template/lt-0example0000001", map[string]string{
				"launchTemplateName|": `"web"`, "imageId|": `"ami-0example0000001"`, "instanceType|": `"t3.nano"`, "iamInstanceProfile|": `{"Name":"app-profile"}`}}}},
		{"ec2.amazonaws.com", "DeleteLaunchTemplate",
			`"requestParameters":{"DeleteLaunchTemplateRequest":{"LaunchTemplateName":"web"}},"responseElements":{"DeleteLaunchTemplateResponse":{"launchTemplate":{"launchTemplateId":"lt-0example0000001","launchTemplateName":"web"}}}`,
			[]want{{"ec2_launch_template", "delete", "arn:aws:ec2:us-east-1:111111111111:launch-template/lt-0example0000001", nil}}},
		{"ec2.amazonaws.com", "CreateFleet",
			`"requestParameters":{"CreateFleetRequest":{"Type":"instant","TargetCapacitySpecification":{"TotalTargetCapacity":2,"DefaultTargetCapacityType":"spot"},"LaunchTemplateConfigs":{"LaunchTemplateSpecification":{"LaunchTemplateId":"lt-0example0000001","Version":"1"},"tag":1}}},` +
				`"responseElements":{"CreateFleetResponse":{"fleetId":"fleet-11111111-2222-3333-4444-555555555555","fleetInstanceSet":{"item":{"instanceIds":{"item":"i-0example0000003"}}}}}`,
			[]want{{"ec2_fleet", "create", "arn:aws:ec2:us-east-1:111111111111:fleet/fleet-11111111-2222-3333-4444-555555555555", map[string]string{
				"type|": `"instant"`, "targetCapacitySpecification|": `{"DefaultTargetCapacityType":"spot","TotalTargetCapacity":2}`,
				"launchTemplateConfigs|": `{"LaunchTemplateSpecification":{"LaunchTemplateId":"lt-0example0000001","Version":"1"},"tag":1}`}}}},
		{"ecr.amazonaws.com", "PutImage",
			`"requestParameters":{"imageManifest":"{\"schemaVersion\": 2}","imageTag":"v1","repositoryName":"web"},"responseElements":{"image":{"imageId":{"imageDigest":"sha256:1111","imageTag":"v1"},"registryId":"111111111111","repositoryName":"web"}}`,
			[]want{{"ecr_repository", "update", "arn:aws:ecr:us-east-1:111111111111:repository/web", map[string]string{"imageTags/v1|": `"sha256:1111"`}}}},
		{"ecr.amazonaws.com", "PutImage",
			`"requestParameters":{"imageManifest":"{\"schemaVersion\": 2}","repositoryName":"web"},"responseElements":{"image":{"imageId":{"imageDigest":"sha256:2222"},"registryId":"111111111111","repositoryName":"web"}}`,
			[]want{{"ecr_repository", "update", "arn:aws:ecr:us-east-1:111111111111:repository/web", map[string]string{"images|add": `"sha256:2222"`}}}},
		{"lambda.amazonaws.com", "UpdateFunctionCode20150331v2",
			`"requestParameters":{"functionName":"app","imageUri":"111111111111.dkr.ecr.us-east-1.amazonaws.com/web:v1","publish":false},"responseElements":{"codeSha256":"c2hhMjU2","functionName":"app"}`,
			[]want{{"lambda_function", "update", "arn:aws:lambda:us-east-1:111111111111:function:app", map[string]string{
				"code/imageUri|": `"111111111111.dkr.ecr.us-east-1.amazonaws.com/web:v1"`, "code/codeSha256|": `"c2hhMjU2"`}}}},
		{"lambda.amazonaws.com", "UpdateFunctionCode20150331v2",
			`"requestParameters":{"functionName":"app","s3Bucket":"example-artifacts","s3Key":"app/v2.zip"},"responseElements":{"codeSha256":"c2hhMjU2"}`,
			[]want{{"lambda_function", "update", "arn:aws:lambda:us-east-1:111111111111:function:app", map[string]string{
				"code/s3Bucket|": `"example-artifacts"`, "code/s3Key|": `"app/v2.zip"`, "code/codeSha256|": `"c2hhMjU2"`}}}},
		// A zip upload logs neither the code nor where it came from; the
		// response's codeSha256 still identifies it.
		{"lambda.amazonaws.com", "UpdateFunctionCode20150331v2",
			`"requestParameters":{"dryRun":false,"functionName":"app","publish":false},"responseElements":{"codeSha256":"c2hhMjU2"}`,
			[]want{{"lambda_function", "update", "arn:aws:lambda:us-east-1:111111111111:function:app", map[string]string{"code/codeSha256|": `"c2hhMjU2"`}}}},
	}
	for _, c := range cases {
		tel := telemetry.NewIngest(observed)
		rows, res := newN(tel).Normalize(parse(t, writeRec(t, c.source, c.name, c.extra)), "ref", observed)
		if res != Change || len(rows) != len(c.rows) {
			t.Errorf("%s %s: result %d, %d rows, want %d rule rows", c.source, c.name, res, len(rows), len(c.rows))
			continue
		}
		for i, w := range c.rows {
			r := rows[i]
			if r.EntityType != w.entityType || r.Action != w.action || r.Subject != w.subject || !keyed(r) {
				t.Errorf("%s %s: row %s %s %s (key %s), want %s %s %s", c.source, c.name, r.EntityType, r.Action, r.Subject, r.EntityKey, w.entityType, w.action, w.subject)
			}
			got := map[string]string{}
			for _, ch := range r.Changed {
				v := string(ch.After)
				switch {
				case ch.Secret:
					v = "secret"
				case !ch.AfterKnown:
					v = "?"
				}
				got[ch.Path+"|"+ch.Op] = v
			}
			if w.changes == nil {
				w.changes = map[string]string{}
			}
			if len(got) != len(w.changes) {
				t.Errorf("%s %s: changes %v, want %v", c.source, c.name, got, w.changes)
				continue
			}
			for k, v := range w.changes {
				if got[k] != v {
					t.Errorf("%s %s: change %s = %s, want %s (all: %v)", c.source, c.name, k, got[k], v, got)
				}
			}
			b, _ := json.Marshal(r)
			for _, secret := range []string{"AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnly", "HIDDEN_DUE_TO_SECURITY_REASONS", "sensitiveDataRemoved"} {
				if strings.Contains(string(b), secret) {
					t.Errorf("%s %s: row holds %q: %s", c.source, c.name, secret, b)
				}
			}
		}
	}
}

// A call these rules cannot name a subject for is kept as a no-rule row,
// not dropped: a command sent by tag names no instance, and a grant
// retired by its token names no key.
func TestRuleSet18NoSubject(t *testing.T) {
	n := newN(nil)
	for _, c := range []struct{ source, name, extra string }{
		{"ssm.amazonaws.com", "SendCommand", `"requestParameters":{"documentName":"AWS-RunShellScript","targets":[{"key":"tag:env","values":["prod"]}],"parameters":"HIDDEN_DUE_TO_SECURITY_REASONS"},"responseElements":{"command":{"commandId":"c-1"}}`},
		{"kms.amazonaws.com", "RetireGrant", `"requestParameters":{"grantToken":"AQpAM2Example"}`},
		// The logged shape with no resources entry names no key either.
		{"kms.amazonaws.com", "RetireGrant", `"requestParameters":null,"additionalEventData":{"grantId":"g-4"}`},
	} {
		rows, res := n.Normalize(parse(t, writeRec(t, c.source, c.name, c.extra)), "ref", observed)
		if res != NoRule || len(rows) != 1 || rows[0].Changed[0].Path != timeline.AnyPath {
			t.Errorf("%s: result %d, rows %+v, want one no-rule row", c.name, res, rows)
		}
	}
}

// Rule set 18's ignored calls are counted, not stored.
func TestRuleSet18Ignored(t *testing.T) {
	tel := telemetry.NewIngest(observed)
	n := newN(tel)
	for _, c := range [][2]string{
		{"config.amazonaws.com", "PutEvaluations"},
		{"ssm.amazonaws.com", "PutConfigurePackageResult"},
		{"logs.amazonaws.com", "CreateLogStream"},
	} {
		if rows, r := n.Normalize(parse(t, writeRec(t, c[0], c[1], `"requestParameters":{"logGroupName":"/app","logStreamName":"s-1"}`)), "ref", observed); r != Ignored || len(rows) != 0 {
			t.Errorf("%s: result %d, %d rows", c[1], r, len(rows))
		}
	}
	if tel.EventsIgnored.Load() != 3 || tel.EventsNoRule.Load() != 0 {
		t.Errorf("ignored %d, no rule %d", tel.EventsIgnored.Load(), tel.EventsNoRule.Load())
	}
}

// Deleting a log stream deletes its events, so the call is stored with its
// caller (rule set 20).
func TestDeleteLogStreamStored(t *testing.T) {
	n := newN(nil)
	rows, r := n.Normalize(parse(t, writeRec(t, "logs.amazonaws.com", "DeleteLogStream", `"requestParameters":{"logGroupName":"/app","logStreamName":"s-1"}`)), "ref", observed)
	if r != NoRule || len(rows) != 1 || rows[0].SourceAction != "DeleteLogStream" || rows[0].Actor.SourceIdentity == "" {
		t.Errorf("result %d, rows %+v, want one row that names the caller", r, rows)
	}
}

// The stored copy of the record keeps neither the pushed SSH key's text, an
// automation's parameters, nor a KMS grant token.
func TestRuleSet18RawCopy(t *testing.T) {
	n := newN(nil)
	for _, c := range []struct{ source, name, extra, secret string }{
		{"ec2-instance-connect.amazonaws.com", "SendSSHPublicKey",
			`"requestParameters":{"instanceId":"i-0example0000001","instanceOSUser":"ec2-user","sSHPublicKey":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnlyNotARealKey0000000000000000 ops@example.com"}`,
			"AAAAC3NzaC1lZDI1NTE5AAAAIExampleOnly"},
		{"ssm.amazonaws.com", "StartAutomationExecution",
			`"requestParameters":{"documentName":"Example-Runbook","parameters":{"DbAdminLogin":["opsadmin-EXAMPLEparam0009"]}},"responseElements":{"automationExecutionId":"aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb"}`,
			"EXAMPLEparam0009"},
		{"kms.amazonaws.com", "CreateGrant",
			`"requestParameters":{"keyId":"11111111-2222-3333-4444-555555555555","granteePrincipal":"arn:aws:iam::111111111111:role/app","operations":["Decrypt"]},"responseElements":{"grantId":"g-1","grantToken":"AQpAMEXAMPLEgranttoken0010"}`,
			"EXAMPLEgranttoken0010"},
		{"kms.amazonaws.com", "RetireGrant", `"requestParameters":{"grantToken":"AQpAMEXAMPLEgranttoken0011"}`, "EXAMPLEgranttoken0011"},
	} {
		raw := writeRec(t, c.source, c.name, c.extra)
		cp, err := n.Rules.RawRecord([]byte(raw), c.source, c.name, n.Hinter)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if strings.Contains(string(cp.Record), c.secret) {
			t.Errorf("%s: stored copy holds %q: %s", c.name, c.secret, cp.Record)
		}
	}
}

// A grant retired by its token, in the logged shape: the key is in
// resources but no grant id is logged, so the row names the key and says
// only that the key changed.
func TestRetireGrantByTokenNamesKey(t *testing.T) {
	const keyARN = "arn:aws:kms:us-east-1:111111111111:key/11111111-2222-3333-4444-555555555555"
	extra := `"requestParameters":{"grantToken":"AQpAM2Example"},"resources":[{"accountId":"111111111111","type":"AWS::KMS::Key","ARN":"` + keyARN + `"}]`
	rows, _ := newN(nil).Normalize(parse(t, writeRec(t, "kms.amazonaws.com", "RetireGrant", extra)), "ref", observed)
	if len(rows) != 1 || rows[0].Subject != keyARN {
		t.Fatalf("rows %+v, want one row on %s", rows, keyARN)
	}
	for _, ch := range rows[0].Changed {
		if strings.HasPrefix(ch.Path, "grants/") {
			t.Errorf("change %s names a grant the record does not name", ch.Path)
		}
	}
	if b, _ := json.Marshal(rows[0]); strings.Contains(string(b), "AQpAM2Example") {
		t.Errorf("row holds the grant token: %s", b)
	}
}
