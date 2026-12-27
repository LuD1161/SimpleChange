package normalize

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// rec builds a synthetic successful management write in account
// 111111111111. extra is the rest of the record's JSON fields.
func writeRec(t *testing.T, source, name, extra string) string {
	t.Helper()
	if extra != "" {
		extra = "," + extra
	}
	return fmt.Sprintf(`{%s,"eventSource":%q,"eventName":%q,"readOnly":false,"eventType":"AwsApiCall","eventCategory":"Management",`+
		`"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/admin/alice@example.com","accountId":"111111111111","accessKeyId":"ASIAEXAMPLEKEY000001"}%s}`,
		head, source, name, extra)
}

// addedInV14 lists the 45 calls rule set 14 added.
var addedInV14 = func() [][2]string {
	var out [][2]string
	for src, names := range map[string]string{
		"cloudformation.amazonaws.com": "CreateStackSet UpdateStackSet DeleteStackSet CreateStackInstances DeleteStackInstances ExecuteChangeSet",
		"organizations.amazonaws.com":  "AttachPolicy DetachPolicy",
		"sso.amazonaws.com":            "CreateAccountAssignment DeleteAccountAssignment",
		"iam.amazonaws.com": "PutRolePermissionsBoundary DeleteRolePermissionsBoundary UpdateRole CreateInstanceProfile DeleteInstanceProfile " +
			"AddRoleToInstanceProfile RemoveRoleFromInstanceProfile CreateOpenIDConnectProvider DeleteOpenIDConnectProvider",
		"kms.amazonaws.com":            "PutKeyPolicy ScheduleKeyDeletion CancelKeyDeletion DisableKey EnableKey",
		"secretsmanager.amazonaws.com": "PutSecretValue PutResourcePolicy DeleteResourcePolicy",
		"rds.amazonaws.com":            "CreateDBInstance ModifyDBInstance DeleteDBInstance",
		"ec2.amazonaws.com": "ModifySecurityGroupRules CreateRoute DeleteRoute ReplaceRoute AssociateIamInstanceProfile " +
			"ModifyNetworkInterfaceAttribute RebootInstances StopInstances StartInstances",
		"cloudtrail.amazonaws.com": "UpdateTrail",
		"guardduty.amazonaws.com":  "CreateDetector UpdateDetector DeleteDetector",
		"s3.amazonaws.com":         "PutAccountPublicAccessBlock DeleteAccountPublicAccessBlock",
	} {
		for _, n := range strings.Fields(names) {
			out = append(out, [2]string{src, n})
		}
	}
	return out
}()

// Writes rule set 13 dropped: each now makes a row of
// the expected entity type and action, from a synthetic record shaped as
// AWS documents the call.
func TestRuleSetCoversReportedWrites(t *testing.T) {
	sg := `"requestParameters":{"ModifySecurityGroupRulesRequest":{"GroupId":"sg-0example0000001","SecurityGroupRule":{"SecurityGroupRuleId":"sgr-0example0000001"}}}`
	cases := []struct {
		source, name, extra, entityType, action, subject string
	}{
		{"cloudformation.amazonaws.com", "CreateStackSet", `"requestParameters":{"stackSetName":"baseline","permissionModel":"SERVICE_MANAGED"},"responseElements":{"stackSetId":"baseline:11111111-2222-3333-4444-555555555555"}`,
			"cloudformation_stack_set", "create", "arn:aws:cloudformation:us-east-1:111111111111:stackset/baseline"},
		{"cloudformation.amazonaws.com", "UpdateStackSet", `"requestParameters":{"stackSetName":"baseline"}`, "cloudformation_stack_set", "update", ""},
		{"cloudformation.amazonaws.com", "DeleteStackInstances", `"requestParameters":{"stackSetName":"baseline","accounts":["222222222222"],"regions":["us-east-1"],"retainStacks":false}`, "cloudformation_stack_set", "update", ""},
		{"cloudformation.amazonaws.com", "ExecuteChangeSet", `"requestParameters":{"changeSetName":"cs-1","stackName":"app"}`, "cloudformation_stack", "update", "arn:aws:cloudformation:us-east-1:111111111111:stack/app"},
		{"organizations.amazonaws.com", "AttachPolicy", `"requestParameters":{"policyId":"p-examplepolicy","targetId":"222222222222"}`, "organizations_policy", "update", "arn:aws:organizations::111111111111:policy/p-examplepolicy"},
		{"sso.amazonaws.com", "CreateAccountAssignment", `"requestParameters":{"instanceArn":"arn:aws:sso:::instance/ssoins-1111111111111111","targetId":"222222222222","targetType":"AWS_ACCOUNT","permissionSetArn":"arn:aws:sso:::permissionSet/ssoins-1111111111111111/ps-1111111111111111","principalType":"USER","principalId":"11111111-2222-3333-4444-555555555555"}`,
			"sso_permission_set", "update", "arn:aws:sso:::permissionSet/ssoins-1111111111111111/ps-1111111111111111"},
		{"iam.amazonaws.com", "PutRolePermissionsBoundary", `"requestParameters":{"roleName":"app","permissionsBoundary":"arn:aws:iam::111111111111:policy/boundary"}`, "iam_role", "update", "arn:aws:iam::111111111111:role/app"},
		{"iam.amazonaws.com", "UpdateRole", `"requestParameters":{"roleName":"app","maxSessionDuration":43200}`, "iam_role", "update", ""},
		{"iam.amazonaws.com", "AddRoleToInstanceProfile", `"requestParameters":{"instanceProfileName":"app-profile","roleName":"app"}`, "iam_instance_profile", "update", "arn:aws:iam::111111111111:instance-profile/app-profile"},
		{"iam.amazonaws.com", "CreateOpenIDConnectProvider", `"requestParameters":{"url":"https://token.example.com","clientIDList":["sts.amazonaws.com"]},"responseElements":{"openIDConnectProviderArn":"arn:aws:iam::111111111111:oidc-provider/token.example.com"}`,
			"iam_openidconnect_provider", "create", "arn:aws:iam::111111111111:oidc-provider/token.example.com"},
		{"kms.amazonaws.com", "PutKeyPolicy", `"requestParameters":{"keyId":"11111111-2222-3333-4444-555555555555","policyName":"default","policy":"{}"}`, "kms_key", "update", "arn:aws:kms:us-east-1:111111111111:key/11111111-2222-3333-4444-555555555555"},
		{"kms.amazonaws.com", "ScheduleKeyDeletion", `"requestParameters":{"keyId":"arn:aws:kms:us-east-1:111111111111:key/11111111-2222-3333-4444-555555555555","pendingWindowInDays":7},"responseElements":{"deletionDate":"Nov 9, 2026, 12:00:00 AM"}`,
			"kms_key", "update", "arn:aws:kms:us-east-1:111111111111:key/11111111-2222-3333-4444-555555555555"},
		{"secretsmanager.amazonaws.com", "PutSecretValue", `"requestParameters":{"secretId":"prod/db"}`, "secretsmanager_secret", "update", "arn:aws:secretsmanager:us-east-1:111111111111:secret:prod/db"},
		{"secretsmanager.amazonaws.com", "PutResourcePolicy", `"requestParameters":{"secretId":"prod/db","resourcePolicy":"{}"}`, "secretsmanager_secret", "update", ""},
		{"rds.amazonaws.com", "ModifyDBInstance", `"requestParameters":{"dBInstanceIdentifier":"prod-db","publiclyAccessible":true}`, "rds_db_instance", "update", "arn:aws:rds:us-east-1:111111111111:db:prod-db"},
		{"rds.amazonaws.com", "DeleteDBInstance", `"requestParameters":{"dBInstanceIdentifier":"prod-db","skipFinalSnapshot":true}`, "rds_db_instance", "delete", ""},
		{"ec2.amazonaws.com", "ModifySecurityGroupRules", sg, "ec2_security_group", "update", "arn:aws:ec2:us-east-1:111111111111:security-group/sg-0example0000001"},
		{"ec2.amazonaws.com", "CreateRoute", `"requestParameters":{"routeTableId":"rtb-0example0000001","destinationCidrBlock":"0.0.0.0/0","gatewayId":"igw-0example0000001"}`, "ec2_route_table", "update", "arn:aws:ec2:us-east-1:111111111111:route-table/rtb-0example0000001"},
		{"ec2.amazonaws.com", "AssociateIamInstanceProfile", `"requestParameters":{"AssociateIamInstanceProfileRequest":{"InstanceId":"i-0example0000001","IamInstanceProfile":{"Name":"app-profile"}}}`, "ec2_instance", "update", "arn:aws:ec2:us-east-1:111111111111:instance/i-0example0000001"},
		{"ec2.amazonaws.com", "AssociateIamInstanceProfile", `"requestParameters":{"instanceId":"i-0example0000001","iamInstanceProfile":{"name":"app-profile"}}`, "ec2_instance", "update", "arn:aws:ec2:us-east-1:111111111111:instance/i-0example0000001"},
		{"ec2.amazonaws.com", "ModifyNetworkInterfaceAttribute", `"requestParameters":{"networkInterfaceId":"eni-0example0000001","groupSet":{"items":[{"groupId":"sg-0example0000001"}]}}`, "ec2_resource", "update", "arn:aws:ec2:us-east-1:111111111111:network-interface/eni-0example0000001"},
		{"ec2.amazonaws.com", "RebootInstances", `"requestParameters":{"instancesSet":{"items":[{"instanceId":"i-0example0000001"}]}}`, "ec2_instance", "update", "arn:aws:ec2:us-east-1:111111111111:instance/i-0example0000001"},
		{"cloudtrail.amazonaws.com", "UpdateTrail", `"requestParameters":{"name":"org-trail","isMultiRegionTrail":false}`, "cloudtrail_trail", "update", "arn:aws:cloudtrail:us-east-1:111111111111:trail/org-trail"},
		{"guardduty.amazonaws.com", "DeleteDetector", `"requestParameters":{"detectorId":"11111111111111111111111111111111"}`, "guardduty_detector", "delete", "arn:aws:guardduty:us-east-1:111111111111:detector/11111111111111111111111111111111"},
		{"s3.amazonaws.com", "PutAccountPublicAccessBlock", `"requestParameters":{"PublicAccessBlockConfiguration":{"BlockPublicAcls":false,"IgnorePublicAcls":false,"BlockPublicPolicy":false,"RestrictPublicBuckets":false}}`,
			"s3_account_public_access_block", "update", "arn:aws:s3::111111111111:account-public-access-block"},

		// The counterparts added with them, each shaped as the API
		// reference documents its request (CloudTrail logs the members
		// in camelCase; EC2's newer calls log a PascalCase *Request
		// wrapper, the S3 Control calls PascalCase bodies).
		{"cloudformation.amazonaws.com", "DeleteStackSet", `"requestParameters":{"stackSetName":"baseline"}`, "cloudformation_stack_set", "delete", "arn:aws:cloudformation:us-east-1:111111111111:stackset/baseline"},
		{"cloudformation.amazonaws.com", "CreateStackInstances", `"requestParameters":{"stackSetName":"baseline","accounts":["222222222222"],"regions":["us-east-1","eu-west-1"]}`, "cloudformation_stack_set", "update", ""},
		{"organizations.amazonaws.com", "DetachPolicy", `"requestParameters":{"policyId":"p-examplepolicy","targetId":"ou-exam-11111111"}`, "organizations_policy", "update", "arn:aws:organizations::111111111111:policy/p-examplepolicy"},
		{"sso.amazonaws.com", "DeleteAccountAssignment", `"requestParameters":{"instanceArn":"arn:aws:sso:::instance/ssoins-1111111111111111","targetId":"222222222222","targetType":"AWS_ACCOUNT","permissionSetArn":"arn:aws:sso:::permissionSet/ssoins-1111111111111111/ps-1111111111111111","principalType":"GROUP","principalId":"11111111-2222-3333-4444-555555555555"}`,
			"sso_permission_set", "update", "arn:aws:sso:::permissionSet/ssoins-1111111111111111/ps-1111111111111111"},
		{"iam.amazonaws.com", "DeleteRolePermissionsBoundary", `"requestParameters":{"roleName":"app"}`, "iam_role", "update", "arn:aws:iam::111111111111:role/app"},
		{"iam.amazonaws.com", "CreateInstanceProfile", `"requestParameters":{"instanceProfileName":"app-profile","path":"/"}`, "iam_instance_profile", "create", "arn:aws:iam::111111111111:instance-profile/app-profile"},
		{"iam.amazonaws.com", "DeleteInstanceProfile", `"requestParameters":{"instanceProfileName":"app-profile"}`, "iam_instance_profile", "delete", "arn:aws:iam::111111111111:instance-profile/app-profile"},
		{"iam.amazonaws.com", "RemoveRoleFromInstanceProfile", `"requestParameters":{"instanceProfileName":"app-profile","roleName":"app"}`, "iam_instance_profile", "update", "arn:aws:iam::111111111111:instance-profile/app-profile"},
		{"iam.amazonaws.com", "DeleteOpenIDConnectProvider", `"requestParameters":{"openIDConnectProviderArn":"arn:aws:iam::111111111111:oidc-provider/token.example.com"}`, "iam_openidconnect_provider", "delete", "arn:aws:iam::111111111111:oidc-provider/token.example.com"},
		{"kms.amazonaws.com", "CancelKeyDeletion", `"requestParameters":{"keyId":"11111111-2222-3333-4444-555555555555"},"responseElements":{"keyId":"arn:aws:kms:us-east-1:111111111111:key/11111111-2222-3333-4444-555555555555"}`, "kms_key", "update", "arn:aws:kms:us-east-1:111111111111:key/11111111-2222-3333-4444-555555555555"},
		{"kms.amazonaws.com", "DisableKey", `"requestParameters":{"keyId":"11111111-2222-3333-4444-555555555555"}`, "kms_key", "update", "arn:aws:kms:us-east-1:111111111111:key/11111111-2222-3333-4444-555555555555"},
		{"kms.amazonaws.com", "EnableKey", `"requestParameters":{"keyId":"arn:aws:kms:us-east-1:111111111111:key/11111111-2222-3333-4444-555555555555"}`, "kms_key", "update", "arn:aws:kms:us-east-1:111111111111:key/11111111-2222-3333-4444-555555555555"},
		{"secretsmanager.amazonaws.com", "DeleteResourcePolicy", `"requestParameters":{"secretId":"arn:aws:secretsmanager:us-east-1:111111111111:secret:prod/db-AbCdEf"}`, "secretsmanager_secret", "update", "arn:aws:secretsmanager:us-east-1:111111111111:secret:prod/db-AbCdEf"},
		{"rds.amazonaws.com", "CreateDBInstance", `"requestParameters":{"dBInstanceIdentifier":"prod-db","dBInstanceClass":"db.t4g.micro","engine":"postgres","masterUsername":"admin","publiclyAccessible":false,"storageEncrypted":true},"responseElements":{"dBInstanceArn":"arn:aws:rds:us-east-1:111111111111:db:prod-db","pendingModifiedValues":{"masterUserPassword":"****"}}`,
			"rds_db_instance", "create", "arn:aws:rds:us-east-1:111111111111:db:prod-db"},
		{"ec2.amazonaws.com", "DeleteRoute", `"requestParameters":{"routeTableId":"rtb-0example0000001","destinationIpv6CidrBlock":"::/0"}`, "ec2_route_table", "update", "arn:aws:ec2:us-east-1:111111111111:route-table/rtb-0example0000001"},
		{"ec2.amazonaws.com", "ReplaceRoute", `"requestParameters":{"routeTableId":"rtb-0example0000001","destinationCidrBlock":"0.0.0.0/0","natGatewayId":"nat-0example0000001"}`, "ec2_route_table", "update", "arn:aws:ec2:us-east-1:111111111111:route-table/rtb-0example0000001"},
		{"ec2.amazonaws.com", "StopInstances", `"requestParameters":{"instancesSet":{"items":[{"instanceId":"i-0example0000001"}]},"force":false}`, "ec2_instance", "update", "arn:aws:ec2:us-east-1:111111111111:instance/i-0example0000001"},
		{"ec2.amazonaws.com", "StartInstances", `"requestParameters":{"instancesSet":{"items":[{"instanceId":"i-0example0000001"}]}}`, "ec2_instance", "update", "arn:aws:ec2:us-east-1:111111111111:instance/i-0example0000001"},
		{"guardduty.amazonaws.com", "CreateDetector", `"requestParameters":{"enable":true,"findingPublishingFrequency":"SIX_HOURS"},"responseElements":{"detectorId":"11111111111111111111111111111111"}`, "guardduty_detector", "create", "arn:aws:guardduty:us-east-1:111111111111:detector/11111111111111111111111111111111"},
		{"guardduty.amazonaws.com", "UpdateDetector", `"requestParameters":{"detectorId":"11111111111111111111111111111111","enable":false}`, "guardduty_detector", "update", "arn:aws:guardduty:us-east-1:111111111111:detector/11111111111111111111111111111111"},
		{"s3.amazonaws.com", "DeleteAccountPublicAccessBlock", `"requestParameters":{"x-amz-account-id":"111111111111"}`, "s3_account_public_access_block", "update", "arn:aws:s3::111111111111:account-public-access-block"},

		// Optional members left out, or given in their other documented
		// form.
		{"cloudformation.amazonaws.com", "DeleteStackInstances", `"requestParameters":{"stackSetName":"baseline","deploymentTargets":{"organizationalUnitIds":["ou-exam-11111111"]},"regions":["us-east-1"],"retainStacks":true}`, "cloudformation_stack_set", "update", ""},
		{"cloudformation.amazonaws.com", "CreateStackInstances", `"requestParameters":{"stackSetName":"baseline","deploymentTargets":{"organizationalUnitIds":["ou-exam-11111111"]},"regions":["us-east-1"]}`, "cloudformation_stack_set", "update", ""},
		{"cloudformation.amazonaws.com", "ExecuteChangeSet", `"requestParameters":{"changeSetName":"cs-1","stackName":"arn:aws:cloudformation:us-east-1:111111111111:stack/app/11111111-2222-3333-4444-555555555555"}`,
			"cloudformation_stack", "update", "arn:aws:cloudformation:us-east-1:111111111111:stack/app/11111111-2222-3333-4444-555555555555"},
		{"cloudformation.amazonaws.com", "CreateStackSet", `"requestParameters":{"stackSetName":"baseline","templateURL":"https://example.com/t.yaml"}`, "cloudformation_stack_set", "create", "arn:aws:cloudformation:us-east-1:111111111111:stackset/baseline"},
		{"iam.amazonaws.com", "UpdateRole", `"requestParameters":{"roleName":"app","description":"app role"}`, "iam_role", "update", "arn:aws:iam::111111111111:role/app"},
		{"rds.amazonaws.com", "ModifyDBInstance", `"requestParameters":{"dBInstanceIdentifier":"prod-db","applyImmediately":true,"masterUserPassword":"****"},"responseElements":{"pendingModifiedValues":{"masterUserPassword":"****"}}`, "rds_db_instance", "update", "arn:aws:rds:us-east-1:111111111111:db:prod-db"},
		{"rds.amazonaws.com", "DeleteDBInstance", `"requestParameters":{"dBInstanceIdentifier":"prod-db","skipFinalSnapshot":false,"finalDBSnapshotIdentifier":"prod-db-final","deleteAutomatedBackups":true}`, "rds_db_instance", "delete", "arn:aws:rds:us-east-1:111111111111:db:prod-db"},
		{"ec2.amazonaws.com", "ModifyNetworkInterfaceAttribute", `"requestParameters":{"networkInterfaceId":"eni-0example0000001","sourceDestCheck":{"value":false}}`, "ec2_resource", "update", "arn:aws:ec2:us-east-1:111111111111:network-interface/eni-0example0000001"},
		{"ec2.amazonaws.com", "CreateRoute", `"requestParameters":{"routeTableId":"rtb-0example0000001","destinationPrefixListId":"pl-0example0000001","transitGatewayId":"tgw-0example0000001"}`, "ec2_route_table", "update", ""},
		{"cloudtrail.amazonaws.com", "UpdateTrail", `"requestParameters":{"name":"arn:aws:cloudtrail:us-east-1:111111111111:trail/org-trail","s3BucketName":"example-trail-bucket"}`, "cloudtrail_trail", "update", "arn:aws:cloudtrail:us-east-1:111111111111:trail/org-trail"},
		{"secretsmanager.amazonaws.com", "PutSecretValue", `"requestParameters":{"secretId":"prod/db","clientRequestToken":"11111111-2222-3333-4444-555555555555","secretString":"HIDDEN_DUE_TO_SECURITY_REASONS"}`, "secretsmanager_secret", "update", "arn:aws:secretsmanager:us-east-1:111111111111:secret:prod/db"},
	}
	covered := map[[2]string]bool{}
	for _, c := range cases {
		covered[[2]string{c.source, c.name}] = true
	}
	// Every call rule set 14 added has a documented-shape case here.
	for _, k := range addedInV14 {
		if !covered[k] {
			t.Errorf("%s %s: added in rule set 14 but has no documented-shape case", k[0], k[1])
		}
		if e := newN(nil).Rules.Lookup(k[0], k[1]); e == nil || !e.Change {
			t.Errorf("%s %s: not a change rule", k[0], k[1])
		}
	}
	for _, c := range cases {
		tel := telemetry.NewIngest(observed)
		rows, res := newN(tel).Normalize(parse(t, writeRec(t, c.source, c.name, c.extra)), "ref", observed)
		if res != Change || len(rows) != 1 {
			t.Errorf("%s %s: result %d, %d rows, want a rule's row", c.source, c.name, res, len(rows))
			continue
		}
		r := rows[0]
		if r.EntityType != c.entityType || r.Action != c.action || (c.subject != "" && r.Subject != c.subject) || !keyed(r) {
			t.Errorf("%s %s: row %s %s %s (key %s), want %s %s %s", c.source, c.name, r.EntityType, r.Action, r.Subject, r.EntityKey, c.entityType, c.action, c.subject)
		}
	}
}

// Changes made through these rules carry their documented values, and a
// secret value never reaches a row.
func TestReportedWritesValues(t *testing.T) {
	n := newN(nil)
	one := func(source, name, extra string) timeline.Row {
		t.Helper()
		rows, _ := n.Normalize(parse(t, writeRec(t, source, name, extra)), "ref", observed)
		if len(rows) != 1 {
			t.Fatalf("%s: %d rows", name, len(rows))
		}
		return rows[0]
	}
	changed := func(r timeline.Row) map[string]string {
		m := map[string]string{}
		for _, c := range r.Changed {
			m[c.Path+"|"+c.Op] = string(c.After)
		}
		return m
	}
	// The secret value is in neither the row nor its JSON, even when a
	// (synthetic) record carries it.
	r := one("secretsmanager.amazonaws.com", "PutSecretValue", `"requestParameters":{"secretId":"prod/db","secretString":"hunter2-not-a-real-secret"}`)
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "hunter2") || len(r.Changed) != 1 || r.Changed[0].Path != "secretValue" || !r.Changed[0].Secret || r.Changed[0].AfterKnown {
		t.Errorf("PutSecretValue row %s", b)
	}
	// RDS logs the master password (normally masked) in the request and
	// in the response's pendingModifiedValues; neither reaches a row,
	// even unmasked in a synthetic record.
	for _, name := range []string{"CreateDBInstance", "ModifyDBInstance"} {
		r := one("rds.amazonaws.com", name, `"requestParameters":{"dBInstanceIdentifier":"prod-db","masterUserPassword":"hunter2-not-a-real-secret","publiclyAccessible":false},`+
			`"responseElements":{"pendingModifiedValues":{"masterUserPassword":"hunter2-not-a-real-secret"}}`)
		if b, _ := json.Marshal(r); strings.Contains(string(b), "hunter2") {
			t.Errorf("%s row holds the master password: %s", name, b)
		}
	}
	// A value read as a whole object is hinted whole when a secret field
	// sits anywhere inside it.
	r = one("ec2.amazonaws.com", "ModifyNetworkInterfaceAttribute", `"requestParameters":{"networkInterfaceId":"eni-1","attachment":{"attachmentId":"eni-attach-1","extra":[{"password":"hunter2-not-a-real-secret"}]}}`)
	if b, _ := json.Marshal(r); strings.Contains(string(b), "hunter2") || len(r.Changed) != 1 || !r.Changed[0].Secret || r.Changed[0].AfterKnown {
		t.Errorf("nested secret row %s", b)
	}
	if r := one("ec2.amazonaws.com", "ModifyNetworkInterfaceAttribute", `"requestParameters":{"networkInterfaceId":"eni-1","attachment":{"attachmentId":"eni-attach-1","deleteOnTermination":true}}`); len(r.Changed) != 1 || r.Changed[0].Secret || !r.Changed[0].AfterKnown {
		t.Errorf("an object with no secret field was hinted: %+v", r.Changed)
	}
	if got := changed(one("kms.amazonaws.com", "ScheduleKeyDeletion", `"requestParameters":{"keyId":"k-1"}`)); got["keyState|"] != `"PendingDeletion"` {
		t.Errorf("ScheduleKeyDeletion %v", got)
	}
	if got := changed(one("sso.amazonaws.com", "CreateAccountAssignment", `"requestParameters":{"targetId":"222222222222","permissionSetArn":"arn:aws:sso:::permissionSet/ssoins-1111111111111111/ps-1111111111111111","principalId":"u-1"}`)); got["accountAssignments/222222222222|add"] != `"u-1"` {
		t.Errorf("CreateAccountAssignment %v", got)
	}
	if got := changed(one("organizations.amazonaws.com", "AttachPolicy", `"requestParameters":{"policyId":"p-1","targetId":"ou-root-1"}`)); got["targets|add"] != `"ou-root-1"` {
		t.Errorf("AttachPolicy %v", got)
	}
	if got := changed(one("cloudtrail.amazonaws.com", "UpdateTrail", `"requestParameters":{"name":"t","isMultiRegionTrail":false}`)); len(got) != 1 || got["isMultiRegionTrail|"] != "false" {
		t.Errorf("UpdateTrail %v", got)
	}
	if got := changed(one("ec2.amazonaws.com", "CreateRoute", `"requestParameters":{"routeTableId":"rtb-1","destinationCidrBlock":"0.0.0.0/0"}`)); len(got) != 1 || got["routes|add"] != `"0.0.0.0/0"` {
		t.Errorf("CreateRoute %v", got)
	}
	// A reboot is an operator action, not "anything may have changed".
	if got := changed(one("ec2.amazonaws.com", "RebootInstances", `"requestParameters":{"instancesSet":{"items":[{"instanceId":"i-1"}]}}`)); got["powerAction|"] != `"reboot"` {
		t.Errorf("RebootInstances %v", got)
	}
}

// A successful management write with no rule is kept as a no-rule row on
// each resource the record names (IAM keyed by name, as rules key it), or on
// one account-scoped subject; failed calls, data events, service events and
// records that do not say readOnly=false are not.
func TestNoRuleRows(t *testing.T) {
	tel := telemetry.NewIngest(observed)
	n := newN(tel)
	res := `"resources":[{"ARN":"arn:aws:iam::111111111111:role/service/app","accountId":"111111111111","type":"AWS::IAM::Role"},` +
		`{"ARN":"arn:aws:iam::111111111111:role/service/app"},{"ARN":"*"},{"ARN":"arn:aws:s3:::example-bucket/key.txt"}]`
	rows, r := n.Normalize(parse(t, writeRec(t, "iam.amazonaws.com", "TagRole", `"requestParameters":{"roleName":"app"},`+res)), "ref", observed)
	if r != NoRule || len(rows) != 2 {
		t.Fatalf("TagRole: result %d, %d rows", r, len(rows))
	}
	if rows[0].Subject != "arn:aws:iam::111111111111:role/app" || rows[0].SubjectPath != "/service/" || rows[1].EntityKey != "aws:arn:aws:s3:::example-bucket" {
		t.Errorf("subjects %+v", rows)
	}
	for _, row := range rows {
		if row.EntityType != rules.NoRuleEntityType || row.Action != "update" || row.SourceAction != "TagRole" || row.Outcome != timeline.OutcomeSuccess ||
			len(row.Changed) != 1 || row.Changed[0].Path != timeline.AnyPath || row.Actor.SourceIdentity == "" || !keyed(row) {
			t.Errorf("no-rule row %+v", row)
		}
	}
	// No resources: one account-scoped subject per call name.
	rows, r = n.Normalize(parse(t, writeRec(t, "backup.amazonaws.com", "UpdateBackupPlan", `"requestParameters":{"backupPlanId":"p-1"}`)), "ref", observed)
	if r != NoRule || len(rows) != 1 || rows[0].Subject != "arn:aws:simplechange:us-east-1:111111111111:no-rule/backup.amazonaws.com/UpdateBackupPlan" {
		t.Fatalf("no resources: %d %+v", r, rows)
	}
	// A listed call whose rule cannot name its subject is kept, not dropped.
	rows, r = n.Normalize(parse(t, writeRec(t, "cloudformation.amazonaws.com", "ExecuteChangeSet",
		`"requestParameters":{"changeSetName":"arn:aws:cloudformation:us-east-1:111111111111:changeSet/cs/11111111-2222-3333-4444-555555555555"}`)), "ref", observed)
	if r != NoRule || len(rows) != 1 || rows[0].EntityType != rules.NoRuleEntityType {
		t.Fatalf("subject error: %d %+v", r, rows)
	}
	for _, c := range []struct{ name, rec string }{
		{"failed", strings.Replace(writeRec(t, "backup.amazonaws.com", "UpdateBackupPlan", ""), `"readOnly":false`, `"readOnly":false,"errorCode":"AccessDenied"`, 1)},
		{"data event", strings.Replace(writeRec(t, "s3.amazonaws.com", "PutObject", ""), `"Management"`, `"Data"`, 1)},
		{"service event", strings.Replace(writeRec(t, "backup.amazonaws.com", "UpdateBackupPlan", ""), `"AwsApiCall"`, `"AwsServiceEvent"`, 1)},
		{"no readOnly flag", strings.Replace(writeRec(t, "backup.amazonaws.com", "UpdateBackupPlan", ""), `"readOnly":false,`, ``, 1)},
	} {
		if rows, r := n.Normalize(parse(t, c.rec), "ref", observed); r != Unclassified || len(rows) != 0 {
			t.Errorf("%s: result %d, %d rows, want unclassified", c.name, r, len(rows))
		}
	}
	if tel.EventsNoRule.Load() != 3 || tel.EventsUnclassified.Load() != 6 || tel.EventsSubjectError.Load() != 1 || tel.EventsClassified.Load() != 1 {
		t.Errorf("counters %+v", telemetry.Summarize(telemetry.Run{}, observed, "", "", "", tel, nil).Ingest)
	}
	// A rule set that does not declare no_rule keeps the old behaviour.
	rs, err := rules.Load([]byte(`{"source":"t","version":1,"secret_fields":["password"],"entity_types":{},"events":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if rows, r := (&Normalizer{Rules: rs}).Normalize(parse(t, writeRec(t, "backup.amazonaws.com", "UpdateBackupPlan", "")), "ref", observed); r != Unclassified || len(rows) != 0 {
		t.Errorf("no no_rule type: %d %d", r, len(rows))
	}
}

// The reviewed noise is counted as ignored: no row, not unclassified.
func TestIgnoredCalls(t *testing.T) {
	tel := telemetry.NewIngest(observed)
	n := newN(tel)
	for _, name := range []string{"UpdateInstanceInformation", "UpdateInstanceAssociationStatus", "PutInventory", "PutComplianceItems"} {
		if rows, r := n.Normalize(parse(t, writeRec(t, "ssm.amazonaws.com", name, `"requestParameters":{"instanceId":"i-1"}`)), "ref", observed); r != Ignored || len(rows) != 0 || r.Writes() {
			t.Errorf("%s: result %d, %d rows", name, r, len(rows))
		}
	}
	if tel.EventsIgnored.Load() != 4 || tel.EventsUnclassified.Load() != 0 || tel.EventsNoRule.Load() != 0 {
		t.Errorf("counters %+v", telemetry.Summarize(telemetry.Run{}, observed, "", "", "", tel, nil).Ingest)
	}
}

// Step Functions task callbacks and ECR layer uploads are ignored and
// counted by name; PutImage is still kept as a no-rule row and
// StartExecution has a rule, unless the deployment's config adds them
// (StartExecution's rule is ignorable).
func TestIgnoredCallsByName(t *testing.T) {
	tel := telemetry.NewIngest(observed)
	n := newN(tel)
	tel.TrackIgnored(n.Rules.IgnoredNames())
	calls := [][2]string{{"states.amazonaws.com", "SendTaskSuccess"}, {"states.amazonaws.com", "SendTaskSuccess"}, {"states.amazonaws.com", "SendTaskHeartbeat"},
		{"states.amazonaws.com", "SendTaskFailure"}, {"ecr.amazonaws.com", "InitiateLayerUpload"}, {"ecr.amazonaws.com", "UploadLayerPart"}, {"ecr.amazonaws.com", "CompleteLayerUpload"}}
	for _, c := range calls {
		if rows, r := n.Normalize(parse(t, writeRec(t, c[0], c[1], `"requestParameters":{"taskToken":"x"}`)), "ref", observed); r != Ignored || len(rows) != 0 {
			t.Errorf("%s: result %d, %d rows", c[1], r, len(rows))
		}
	}
	if rows, r := n.Normalize(parse(t, writeRec(t, "ecr.amazonaws.com", "PutImage", `"requestParameters":{"name":"x"}`)), "ref", observed); r != NoRule || len(rows) == 0 {
		t.Errorf("PutImage: result %d, %d rows, want a no-rule row", r, len(rows))
	}
	if rows, r := n.Normalize(parse(t, writeRec(t, "states.amazonaws.com", "StartExecution", sfnStart)), "ref", observed); r != Change || len(rows) != 1 {
		t.Errorf("StartExecution: result %d, %d rows, want a rule row", r, len(rows))
	}
	s := telemetry.Summarize(telemetry.Run{}, observed, "", "", "", tel, nil)
	if s.Ingest["events_ignored"] != 7 || s.Ignored["states.amazonaws.com/SendTaskSuccess"] != 2 || s.Ignored["ecr.amazonaws.com/UploadLayerPart"] != 1 || len(s.Ignored) != 6 {
		t.Errorf("ignored %d %v", s.Ingest["events_ignored"], s.Ignored)
	}
	rs, _, err := n.Rules.WithIgnored([]rules.Call{{EventSource: "states.amazonaws.com", EventName: "StartExecution"}}, []rules.Call{{EventSource: "ecr.amazonaws.com", EventName: "UploadLayerPart"}})
	if err != nil {
		t.Fatal(err)
	}
	tel2 := telemetry.NewIngest(observed)
	tel2.TrackIgnored(rs.IgnoredNames())
	n2 := &Normalizer{Rules: rs, Org: "o", Mode: timeline.ModeBackfill, Tel: tel2, Hinter: n.Hinter}
	if _, r := n2.Normalize(parse(t, writeRec(t, "states.amazonaws.com", "StartExecution", sfnStart)), "ref", observed); r != Ignored {
		t.Errorf("added StartExecution: result %d", r)
	}
	if rows, r := n2.Normalize(parse(t, writeRec(t, "ecr.amazonaws.com", "UploadLayerPart", `"requestParameters":{"name":"x"}`)), "ref", observed); r != NoRule || len(rows) == 0 {
		t.Errorf("kept UploadLayerPart: result %d", r)
	}
	if s := telemetry.Summarize(telemetry.Run{}, observed, "", "", "", tel2, nil); s.Ignored["states.amazonaws.com/StartExecution"] != 1 {
		t.Errorf("added call not counted by name: %v", s.Ignored)
	}
}

// sfnStart is a StartExecution's request and response: the state machine,
// a caller-chosen input that must never be stored, and the execution.
const sfnStart = `"requestParameters":{"stateMachineArn":"arn:aws:states:us-east-1:111111111111:stateMachine:orders","name":"run-1","input":"{\"token\":\"sk-live-0000000000000000\"}"},` +
	`"responseElements":{"executionArn":"arn:aws:states:us-east-1:111111111111:execution:orders:run-1","startDate":"Dec 16, 2026, 5:00:00 PM"}`

// StartExecution is a run of its state machine, recorded as a member of
// executions; the input is not in the row.
func TestStartExecutionIsARunOfItsStateMachine(t *testing.T) {
	n := newN(nil)
	rows, r := n.Normalize(parse(t, writeRec(t, "states.amazonaws.com", "StartExecution", sfnStart)), "ref", observed)
	if r != Change || len(rows) != 1 {
		t.Fatalf("result %d, %d rows", r, len(rows))
	}
	row := rows[0]
	if row.EntityType != "sfn_state_machine" || row.Subject != "arn:aws:states:us-east-1:111111111111:stateMachine:orders" || row.Action != "update" {
		t.Errorf("row %s %s %s", row.EntityType, row.Subject, row.Action)
	}
	if len(row.Changed) != 1 || row.Changed[0].Path != "executions" || row.Changed[0].Op != timeline.OpAdd ||
		string(row.Changed[0].After) != `"arn:aws:states:us-east-1:111111111111:execution:orders:run-1"` {
		t.Errorf("changed %+v", row.Changed)
	}
	b, _ := json.Marshal(row)
	if strings.Contains(string(b), "sk-live") || strings.Contains(string(b), "token") {
		t.Errorf("the row carries the input: %s", b)
	}
}
