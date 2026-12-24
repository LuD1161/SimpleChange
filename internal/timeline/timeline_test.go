package timeline

import (
	"testing"
	"time"
)

func TestCompareIsTotal(t *testing.T) {
	t0 := time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)
	base := Row{OccurredAt: t0, Source: "aws.cloudtrail", SourceEventID: "b", SourceTenant: "1", Subject: "s", Outcome: OutcomeSuccess}
	later, a, tenant, subj := base, base, base, base
	later.OccurredAt = t0.Add(time.Second)
	a.SourceEventID = "a"
	tenant.SourceTenant = "2"
	subj.Subject = "t"
	for _, c := range []struct {
		x, y Row
		want int
	}{{base, later, -1}, {later, base, 1}, {a, base, -1}, {base, tenant, -1}, {base, subj, -1}, {base, base, 0}} {
		if got := Compare(&c.x, &c.y); got != c.want {
			t.Errorf("Compare = %d, want %d", got, c.want)
		}
	}
	if !base.Succeeded() || base.Key().EventKey != base.EventKey() || base.Key().Subject != "s" {
		t.Error("key or outcome helpers wrong")
	}
	if tenant.Key() == base.Key() {
		t.Error("tenant is not part of the row key")
	}
}

func TestSSOPermissionSet(t *testing.T) {
	for in, want := range map[string]string{
		"AWSReservedSSO_ExampleProbe_0123456789abcdef": "ExampleProbe",
		"AWSReservedSSO_Admin_RO_0123456789abcdef":     "Admin_RO",
		"Admin_RO":                     "Admin_RO",
		"ExampleProbe":                 "ExampleProbe",
		"AWSReservedSSO_NoSuffix":      "NoSuffix",
		"AWSReservedSSO__0123456789ab": "_0123456789ab",
	} {
		if got := SSOPermissionSet(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	if SSOSignInKey("111111111111", "P", "u") == SSOSignInKey("111111111111", "P", "v") {
		t.Error("the key must name the user")
	}
}

func TestSSOSignInKeyOf(t *testing.T) {
	created := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	const issuer = "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/us-east-1/AWSReservedSSO_Admin_0123456789abcdef"
	a := Actor{IssuerARN: issuer, OnBehalfOfUserID: "user-0001", SessionCreatedAt: created}
	if got, want := SSOSignInKeyOf(&a), SSOSignInKey("111111111111", "Admin", "user-0001"); got != want {
		t.Errorf("key %q, want %q", got, want)
	}
	for name, b := range map[string]Actor{
		"no user":     {IssuerARN: issuer, SessionCreatedAt: created},
		"no creation": {IssuerARN: issuer, OnBehalfOfUserID: "user-0001"},
		"not sso":     {IssuerARN: "arn:aws:iam::111111111111:role/app", OnBehalfOfUserID: "user-0001", SessionCreatedAt: created},
		"no permset":  {IssuerARN: "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/", OnBehalfOfUserID: "user-0001", SessionCreatedAt: created},
		"no account":  {IssuerARN: "x:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef", OnBehalfOfUserID: "u", SessionCreatedAt: created},
	} {
		if got := SSOSignInKeyOf(&b); got != "" {
			t.Errorf("%s: %q, want none", name, got)
		}
	}
}
