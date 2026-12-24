package identity

import (
	"testing"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

const (
	acct  = "111111111111"
	other = "222222222222"
)

func TestOf(t *testing.T) {
	roleKey := "aws:arn:aws:iam::111111111111:role/deploy"
	cases := []struct {
		name    string
		actor   timeline.Actor
		part    string
		tenant  string
		want    Identity
		comment string
	}{
		{"role session, issuer gives the path",
			timeline.Actor{Type: "AssumedRole", SourceIdentity: "arn:aws:sts::111111111111:assumed-role/deploy/run-1",
				IssuerARN: "arn:aws:iam::111111111111:role/service/deploy"}, "", acct,
			Identity{Kind: KindAssumedRole, CallerARN: "arn:aws:sts::111111111111:assumed-role/deploy/run-1",
				RoleARN: "arn:aws:iam::111111111111:role/service/deploy", RolePathKnown: true, Key: roleKey}, ""},
		{"role session, no issuer: name-only role, path unknown",
			timeline.Actor{Type: "AssumedRole", SourceIdentity: "arn:aws:sts::111111111111:assumed-role/deploy/run-2"}, "", acct,
			Identity{Kind: KindAssumedRole, CallerARN: "arn:aws:sts::111111111111:assumed-role/deploy/run-2",
				RoleARN: "arn:aws:iam::111111111111:role/deploy", Key: roleKey}, ""},
		{"role session, issuer names another role: ignored",
			timeline.Actor{Type: "AssumedRole", SourceIdentity: "arn:aws:sts::111111111111:assumed-role/deploy/run-3",
				IssuerARN: "arn:aws:iam::111111111111:role/deploy-old"}, "", acct,
			Identity{Kind: KindAssumedRole, CallerARN: "arn:aws:sts::111111111111:assumed-role/deploy/run-3",
				RoleARN: "arn:aws:iam::111111111111:role/deploy", Key: roleKey}, ""},
		{"same role name in another account is another principal",
			timeline.Actor{Type: "AssumedRole", SourceIdentity: "arn:aws:sts::222222222222:assumed-role/deploy/run-1"}, "", other,
			Identity{Kind: KindAssumedRole, CallerARN: "arn:aws:sts::222222222222:assumed-role/deploy/run-1",
				RoleARN: "arn:aws:iam::222222222222:role/deploy", Key: "aws:arn:aws:iam::222222222222:role/deploy"}, ""},
		{"GovCloud role session keeps its partition",
			timeline.Actor{Type: "AssumedRole", SourceIdentity: "arn:aws-us-gov:sts::111111111111:assumed-role/deploy/run-1"}, "", acct,
			Identity{Kind: KindAssumedRole, CallerARN: "arn:aws-us-gov:sts::111111111111:assumed-role/deploy/run-1",
				RoleARN: "arn:aws-us-gov:iam::111111111111:role/deploy", Key: "aws:arn:aws-us-gov:iam::111111111111:role/deploy"}, ""},
		{"IAM user with a path is keyed by name",
			timeline.Actor{Type: "IAMUser", SourceIdentity: "arn:aws:iam::111111111111:user/ops/carol"}, "", acct,
			Identity{Kind: KindIAMUser, CallerARN: "arn:aws:iam::111111111111:user/ops/carol", Key: "aws:arn:aws:iam::111111111111:user/carol"}, ""},
		{"root",
			timeline.Actor{Type: "Root", SourceIdentity: "arn:aws:iam::111111111111:root"}, "", acct,
			Identity{Kind: KindRoot, CallerARN: "arn:aws:iam::111111111111:root", Key: "aws:arn:aws:iam::111111111111:root"}, ""},
		{"federated user",
			timeline.Actor{Type: "FederatedUser", SourceIdentity: "arn:aws:sts::111111111111:federated-user/dana"}, "", acct,
			Identity{Kind: KindFederatedUser, CallerARN: "arn:aws:sts::111111111111:federated-user/dana",
				Key: "aws:arn:aws:sts::111111111111:federated-user/dana"}, ""},
		{"AWS service is scoped to the account that logged it",
			timeline.Actor{Type: "AWSService", SourceIdentity: "autoscaling.amazonaws.com"}, "", acct,
			Identity{Kind: KindAWSService, Key: "aws-service:aws:111111111111:autoscaling.amazonaws.com"}, ""},
		{"AWSAccount caller is the account, not the invoking service",
			timeline.Actor{Type: "AWSAccount", SourceIdentity: "cloudformation.amazonaws.com", AccountID: other,
				InvokedBy: "cloudformation.amazonaws.com"}, "", acct,
			Identity{Kind: KindAWSAccount, Key: "aws-account:aws:222222222222"}, ""},
		{"AWSAccount caller with no account id",
			timeline.Actor{Type: "AWSAccount", SourceIdentity: "AIDAEXAMPLEPRINCIPAL"}, "", acct,
			Identity{Kind: KindAWSAccount, Key: "source:AIDAEXAMPLEPRINCIPAL"}, ""},
		{"AWSAccount caller naming nothing",
			timeline.Actor{Type: "AWSAccount"}, "", acct, Identity{Kind: KindNone}, ""},
		{"no identity", timeline.Actor{}, "", acct, Identity{Kind: KindNone}, ""},
		{"service principal without a type",
			timeline.Actor{SourceIdentity: "lambda.amazonaws.com"}, "", acct,
			Identity{Kind: KindAWSService, Key: "aws-service:aws:111111111111:lambda.amazonaws.com"}, ""},
		{"AWSService with no principal", timeline.Actor{Type: "AWSService"}, "", acct, Identity{Kind: KindNone}, ""},
		{"principal id with no ARN",
			timeline.Actor{Type: "IdentityCenterUser", SourceIdentity: "user-1234"}, "", acct,
			Identity{Kind: KindOther, Key: "source:user-1234"}, ""},
		{"other ARN",
			timeline.Actor{Type: "Unknown", SourceIdentity: "arn:aws:identitystore::111111111111:user/abc"}, "", acct,
			Identity{Kind: KindOther, CallerARN: "arn:aws:identitystore::111111111111:user/abc",
				Key: "aws:arn:aws:identitystore::111111111111:user/abc"}, ""},
		{"malformed ARN keeps its text as the key",
			timeline.Actor{Type: "IAMUser", SourceIdentity: "arn:aws:iam::bad:user/x"}, "", acct,
			Identity{Kind: KindIAMUser, CallerARN: "arn:aws:iam::bad:user/x", Key: "source:arn:aws:iam::bad:user/x"}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Of(&c.actor, c.part, c.tenant); got != c.want {
				t.Fatalf("Of = %+v\nwant %+v", got, c.want)
			}
		})
	}
}

// The same account id in two partitions is two accounts.
func TestPartitionScopesServiceAndAccount(t *testing.T) {
	acctCaller := timeline.Actor{Type: "AWSAccount", AccountID: other, InvokedBy: "cloudformation.amazonaws.com"}
	if a, b := Of(&acctCaller, "aws", acct).Key, Of(&acctCaller, "aws-us-gov", acct).Key; a == b || b != "aws-account:aws-us-gov:222222222222" {
		t.Errorf("account keys %q, %q", a, b)
	}
	svc := timeline.Actor{Type: "AWSService", SourceIdentity: "autoscaling.amazonaws.com"}
	if a, b := Of(&svc, "aws", acct).Key, Of(&svc, "aws-cn", acct).Key; a == b || b != "aws-service:aws-cn:111111111111:autoscaling.amazonaws.com" {
		t.Errorf("service keys %q, %q", a, b)
	}
	for in, want := range map[string]string{"arn:aws-us-gov:s3:::b": "aws-us-gov", "AKIAEXAMPLE": "", "arn:": ""} {
		if got := PartitionOf(in); got != want {
			t.Errorf("PartitionOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKeyOfARN(t *testing.T) {
	role := "aws:arn:aws:iam::111111111111:role/deploy"
	for in, want := range map[string]string{
		"arn:aws:iam::111111111111:role/deploy":                  role,
		"arn:aws:iam::111111111111:role/service/deploy":          role,
		"arn:aws:sts::111111111111:assumed-role/deploy/anything": role,
		"arn:aws:iam::111111111111:user/ops/carol":               "aws:arn:aws:iam::111111111111:user/carol",
		"arn:aws:sts::111111111111:assumed-role/":                "aws:arn:aws:sts::111111111111:assumed-role/",
		"arn:aws:sts::111111111111:assumed-role/deploy":          "aws:arn:aws:sts::111111111111:assumed-role/deploy",
		"arn:aws:sts:::assumed-role/deploy/s":                    "aws:arn:aws:sts:::assumed-role/deploy/s",
		"not-an-arn":                                             "source:not-an-arn",
	} {
		if got := KeyOfARN(in); got != want {
			t.Errorf("KeyOfARN(%q) = %q, want %q", in, got, want)
		}
	}
	if got := KeyOfARN("  arn:aws:iam::111111111111:role/deploy\n"); got != role {
		t.Errorf("surrounding whitespace: %q", got)
	}
}
