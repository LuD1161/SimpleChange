package attrib

import (
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// ServiceAccount names an account only when the call's own access key was
// issued to it: a session name, a session ARN or a role assumed later is not
// proof.
func TestServiceAccount(t *testing.T) {
	const (
		eks  = "arn:aws:iam::111111111111:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
		sub  = "system:serviceaccount:payments:api"
		want = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE:" + sub
		role = "arn:aws:iam::111111111111:role/payments-api"
		pod  = "arn:aws:sts::111111111111:assumed-role/payments-api/pod"
	)
	web := func(key, provider, subject string) timeline.Session {
		return timeline.Session{Tenant: "111111111111", EventID: "e-" + key, Kind: timeline.SessionWebIdentity, AccessKeyID: key, SessionARN: pod,
			RoleARN: role, IssuedAt: t0, Expires: t0.Add(time.Hour), Provider: provider, Subject: subject}
	}
	tel := &Telemetry{}
	e := New(Options{Tel: tel, Sessions: []timeline.Session{
		web("ASIAEXAMPLEPOD", eks, sub),
		web("ASIAEXAMPLECI", "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com", "repo:example-org/infra:ref:refs/heads/main"),
		web("ASIAEXAMPLEGITLAB", "arn:aws:iam::111111111111:oidc-provider/gitlab.com", "project_path:example-org/app:ref_type:branch:ref:main"),
		web("ASIAEXAMPLENOPROV", "", sub),
		web("ASIAEXAMPLENONAME", eks, "system:serviceaccount:payments:"),
		web("ASIAEXAMPLENONS", eks, "system:serviceaccount::api"),
		web("ASIAEXAMPLENODE", eks, "system:node:worker"),
		{Tenant: "111111111111", EventID: "chain", Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIAEXAMPLECHAIN", IssuedAt: t0, Expires: t0.Add(time.Hour),
			Caller: timeline.Actor{Type: "AssumedRole", SourceIdentity: pod, AccessKeyID: "ASIAEXAMPLEPOD"}},
	}})
	for _, tc := range []struct {
		name, key string
		at        time.Duration
		want      string
	}{
		{"its own key", "ASIAEXAMPLEPOD", time.Minute, want},
		{"within the clock skew after it expired", "ASIAEXAMPLEPOD", 64 * time.Minute, want},
		{"after the session expired", "ASIAEXAMPLEPOD", 2 * time.Hour, ""},
		{"no account name", "ASIAEXAMPLENONAME", time.Minute, ""},
		{"no namespace", "ASIAEXAMPLENONS", time.Minute, ""},
		{"not a service account", "ASIAEXAMPLENODE", time.Minute, ""},
		{"before the session was issued", "ASIAEXAMPLEPOD", -time.Hour, ""},
		{"same session ARN, another key", "ASIAEXAMPLEOTHER", time.Minute, ""},
		{"no key", "", time.Minute, ""},
		{"a role it assumed", "ASIAEXAMPLECHAIN", time.Minute, ""},
		{"a GitHub Actions run", "ASIAEXAMPLECI", time.Minute, ""},
		{"another identity provider", "ASIAEXAMPLEGITLAB", time.Minute, ""},
		{"issuer not in the record", "ASIAEXAMPLENOPROV", time.Minute, ""},
	} {
		a := timeline.Actor{Type: "AssumedRole", SourceIdentity: pod, IssuerARN: role, AssertedIdentity: sub, AccessKeyID: tc.key}
		if got := e.ServiceAccount(&a, t0.Add(tc.at)); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := e.ServiceAccount(&timeline.Actor{Type: "IAMUser", IssuerARN: role, AccessKeyID: "ASIAEXAMPLEPOD"}, t0.Add(time.Minute)); got != "" {
		t.Errorf("an IAM user is linked to %q", got)
	}
	// A role no web identity assumed costs no session lookup.
	before := tel.SessionLookups.Load()
	if got := e.ServiceAccount(&timeline.Actor{Type: "AssumedRole", IssuerARN: "arn:aws:iam::111111111111:role/other", AccessKeyID: "ASIAEXAMPLEPOD"}, t0.Add(time.Minute)); got != "" {
		t.Errorf("another role is linked to %q", got)
	}
	if n := tel.SessionLookups.Load() - before; n != 0 {
		t.Errorf("%d session lookups for a role no web identity assumed, want 0", n)
	}
}
