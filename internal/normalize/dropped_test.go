package normalize

import (
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/rules"
)

// docs/adr/0012: every write that makes no row says why, and nothing else
// does.
func TestDropReason(t *testing.T) {
	n := newN(nil)
	cases := []struct {
		name, rec, want string
	}{
		{"failed unlisted call", writeRec(t, "ec2.amazonaws.com", "AttachVerifiedAccessTrustProvider", `"errorCode":"AccessDenied"`), DropFailed},
		{"failed listed create, no subject", writeRec(t, "ec2.amazonaws.com", "CreateSecurityGroup", `"errorCode":"InvalidParameterValue","requestParameters":null,"responseElements":null`), DropFailed},
		{"no readOnly flag, no rule",
			strings.Replace(writeRec(t, "example.amazonaws.com", "SetThing", ""), `"readOnly":false,`, "", 1), DropReadOnlyUnknown},
		{"AWS service event, no rule",
			strings.Replace(writeRec(t, "example.amazonaws.com", "RotateSomething", ""), `"eventType":"AwsApiCall"`, `"eventType":"AwsServiceEvent"`, 1), DropServiceEvent},
		{"rule excludes the record", writeRec(t, "s3.amazonaws.com", "TagResource",
			`"requestParameters":{"resource":"arn:aws:s3:us-east-1:111111111111:storage-lens/example"}`), DropNoRow},
		{"failed AWS service event: failed wins",
			strings.Replace(writeRec(t, "example.amazonaws.com", "RotateSomething", `"errorCode":"InternalError"`), `"eventType":"AwsApiCall"`, `"eventType":"AwsServiceEvent"`, 1), DropFailed},
		{"failed, no readOnly flag: failed wins",
			strings.Replace(writeRec(t, "example.amazonaws.com", "SetThing", `"errorCode":"AccessDenied"`), `"readOnly":false,`, "", 1), DropFailed},
		{"AWS service event with no readOnly flag",
			strings.Replace(strings.Replace(writeRec(t, "example.amazonaws.com", "RotateSomething", ""), `"eventType":"AwsApiCall"`, `"eventType":"AwsServiceEvent"`, 1), `"readOnly":false,`, "", 1), DropReadOnlyUnknown},
		{"made a no-rule row", writeRec(t, "example.amazonaws.com", "SetThing", ""), ""},
		{"made a rule's row", writeRec(t, "ec2.amazonaws.com", "RebootInstances", `"requestParameters":{"instancesSet":{"items":[{"instanceId":"i-0example0000001"}]}}`), ""},
		{"read", strings.Replace(writeRec(t, "ec2.amazonaws.com", "DescribeInstances", ""), `"readOnly":false`, `"readOnly":true`, 1), ""},
		{"listed as not a change", writeRec(t, "sts.amazonaws.com", "AssumeRole", ""), ""},
		{"ignored", writeRec(t, "ssm.amazonaws.com", "UpdateInstanceInformation", ""), ""},
		{"data event", strings.Replace(writeRec(t, "s3.amazonaws.com", "PutObject", `"errorCode":"AccessDenied"`), `"eventCategory":"Management"`, `"eventCategory":"Data"`, 1), ""},
	}
	for _, c := range cases {
		rec := parse(t, c.rec)
		rows, res := n.Normalize(rec, "ref", observed)
		if got := n.DropReason(rec, res, rows); got != c.want {
			t.Errorf("%s: reason %q (result %d, %d rows), want %q", c.name, got, res, len(rows), c.want)
		}
	}
}

// A rule set without the no_rule entity type keeps no no-rule rows: such
// writes are dropped with a reason that says so.
func TestDropReasonNoRuleOff(t *testing.T) {
	n := newN(nil)
	rs := *n.Rules
	rs.EntityTypes = map[string]rules.EntityType{}
	for k, v := range n.Rules.EntityTypes {
		if k != rules.NoRuleEntityType {
			rs.EntityTypes[k] = v
		}
	}
	n.Rules = &rs
	rec := parse(t, writeRec(t, "example.amazonaws.com", "SetThing", ""))
	rows, res := n.Normalize(rec, "ref", observed)
	if got := n.DropReason(rec, res, rows); got != DropNoRuleOff || len(rows) != 0 {
		t.Errorf("reason %q, %d rows", got, len(rows))
	}
}
