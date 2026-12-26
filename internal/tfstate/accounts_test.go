package tfstate

import (
	"fmt"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/attrib"
)

const (
	acctA = "111111111111"
	acctB = "222222222222"
	acctC = "333333333333"
	acctD = "444444444444"
)

// multiAccountState builds a state that covers several accounts, as one
// state for an organisation's shared roles does. Each instance is
// {type, name, arn, id}; an empty arn leaves the attribute out.
func multiAccountState(instances ...[4]string) string {
	var rs []string
	for _, in := range instances {
		attrs := fmt.Sprintf(`"id":%q`, in[3])
		if in[2] != "" {
			attrs = fmt.Sprintf(`"arn":%q,%s`, in[2], attrs)
		}
		rs = append(rs, fmt.Sprintf(`{"mode":"managed","type":%q,"name":%q,"instances":[{"attributes":{%s}}]}`, in[0], in[1], attrs))
	}
	return `{"version":4,"serial":1,"lineage":"l","resources":[` + strings.Join(rs, ",") + `]}`
}

func roleARN(acct, name string) string { return "arn:aws:iam::" + acct + ":role/" + name }

func addState(t *testing.T, x *Index, body string, accounts []string) {
	t.Helper()
	if err := x.Add("multi.tfstate", strings.NewReader(body), accounts); err != nil {
		t.Fatal(err)
	}
}

// The same role name in two accounts of one state: each account gets its
// own address, by ARN and by the type+id fallback.
func TestSameNameInTwoAccounts(t *testing.T) {
	x := New(nil)
	addState(t, x, multiAccountState(
		[4]string{"aws_iam_role", "deploy_a", roleARN(acctA, "deploy"), "deploy"},
		[4]string{"aws_iam_role", "deploy_b", roleARN(acctB, "deploy"), "deploy"},
	), nil)
	check(t, x, []lookupCase{
		{acctA, roleARN(acctA, "deploy"), inCode("aws_iam_role.deploy_a")},
		{acctB, roleARN(acctB, "deploy"), inCode("aws_iam_role.deploy_b")},
		// A role with a path in CloudTrail still reaches the right account.
		{acctB, "arn:aws:iam::" + acctB + ":role/ops/deploy", inCode("aws_iam_role.deploy_b")},
	})
}

// A role that exists only in account A is not in code for account B, even
// though the state covers B.
func TestRoleOnlyInOtherAccount(t *testing.T) {
	x := New(nil)
	addState(t, x, multiAccountState(
		[4]string{"aws_iam_role", "only_a", roleARN(acctA, "audit"), "audit"},
		[4]string{"aws_iam_role", "other_b", roleARN(acctB, "other"), "other"},
	), nil)
	check(t, x, []lookupCase{
		{acctA, roleARN(acctA, "audit"), inCode("aws_iam_role.only_a")},
		{acctB, roleARN(acctB, "audit"), notInCode},
	})
}

// Buckets carry no account in their ARN. A bucket name is unique across
// AWS, so an exact ARN match stands for the same bucket from any account.
func TestBucketStillMatchesByState(t *testing.T) {
	x := New(nil)
	addState(t, x, multiAccountState(
		[4]string{"aws_s3_bucket", "logs", "arn:aws:s3:::example-logs", "example-logs"},
		[4]string{"aws_iam_role", "r", roleARN(acctA, "r"), "r"},
	), []string{acctA, acctB})
	check(t, x, []lookupCase{
		{acctA, "arn:aws:s3:::example-logs", inCode("aws_s3_bucket.logs")},
		{acctB, "arn:aws:s3:::example-logs", inCode("aws_s3_bucket.logs")},
		{acctC, "arn:aws:s3:::example-logs", inCode("aws_s3_bucket.logs")},
	})
}

// A resource whose state has no arn has no account of its own: it keeps
// matching any account the state covers.
func TestNoARNFallsBackToStateAccounts(t *testing.T) {
	x := New(nil)
	addState(t, x, multiAccountState(
		[4]string{"aws_iam_role", "bare", "", "bare"},
	), []string{acctA, acctB})
	check(t, x, []lookupCase{
		{acctA, roleARN(acctA, "bare"), inCode("aws_iam_role.bare")},
		{acctB, roleARN(acctB, "bare"), inCode("aws_iam_role.bare")},
		{acctC, roleARN(acctC, "bare"), attrib.Managed{}},
	})
}

// One state over four accounts with a same-named role in a third account
// only: changes to that name in the other two accounts must not take the
// third account's address. Before the account check, the type+id fallback
// accepted any hit whose state covered the change's account.
func TestFourAccountStateNoCrossAccountMatch(t *testing.T) {
	tel := &Telemetry{}
	x := New(tel)
	addState(t, x, multiAccountState(
		[4]string{"aws_iam_role", "platform_c", roleARN(acctC, "platform"), "platform"},
		[4]string{"aws_iam_role", "ci_a", roleARN(acctA, "ci"), "ci"},
		[4]string{"aws_iam_role", "ci_b", roleARN(acctB, "ci"), "ci"},
		[4]string{"aws_iam_role", "ci_d", roleARN(acctD, "ci"), "ci"},
	), nil)
	if got := x.States()[0].Accounts; len(got) != 4 {
		t.Fatalf("derived accounts = %v, want 4", got)
	}
	check(t, x, []lookupCase{
		{acctC, roleARN(acctC, "platform"), inCode("aws_iam_role.platform_c")},
		{acctA, roleARN(acctA, "platform"), notInCode},
		{acctB, roleARN(acctB, "platform"), notInCode},
		{acctD, roleARN(acctD, "ci"), inCode("aws_iam_role.ci_d")},
	})
	if got := tel.Snapshot()["id_other_account"]; got != 2 {
		t.Errorf("id_other_account = %d, want 2", got)
	}
}

// A change whose account is unknown (an ARN without one and no caller
// account) must not take an address that belongs to a specific account.
func TestUnknownAccountTakesNoAccountBoundHit(t *testing.T) {
	x := New(nil)
	addState(t, x, multiAccountState(
		[4]string{"aws_iam_role", "r_a", roleARN(acctA, "r"), "r"},
	), nil)
	check(t, x, []lookupCase{
		{"", "arn:aws:iam:::role/r", attrib.Managed{}},
	})
	if x.matches(hit{owner: "aws:" + acctA}, "", "") {
		t.Error("an account-bound hit matched a change in an unknown account")
	}
	if !x.matches(hit{}, "", "") {
		t.Error("a hit with no account must match a change in an unknown account")
	}
}

// The same account digits in another partition are another account.
func TestPartitionIsPartOfTheAccount(t *testing.T) {
	x := New(nil)
	addState(t, x, multiAccountState(
		[4]string{"aws_iam_role", "gov", "arn:aws-us-gov:iam::" + acctA + ":role/r", "r"},
		[4]string{"aws_iam_role", "other", roleARN(acctA, "other"), "other"},
	), nil)
	check(t, x, []lookupCase{
		{acctA, "arn:aws-us-gov:iam::" + acctA + ":role/r", inCode("aws_iam_role.gov")},
		{acctA, roleARN(acctA, "r"), notInCode},
	})
}
