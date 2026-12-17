package attrib

import (
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

var t0 = time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)

const gh = "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com"

func ciCall(key, sessionName string) timeline.Actor {
	return timeline.Actor{Type: "AssumedRole", SourceIdentity: "arn:aws:sts::111111111111:assumed-role/ci/" + sessionName,
		IssuerARN: "arn:aws:iam::111111111111:role/ci", AssertedIdentity: sessionName, AccessKeyID: key, IdentityProvider: gh}
}

func ghSession(key, sub string) timeline.Session {
	return timeline.Session{Tenant: "111111111111", EventID: "assume-" + key, Kind: timeline.SessionWebIdentity, AccessKeyID: key,
		IssuedAt: t0.Add(-time.Minute), Expires: t0.Add(time.Hour), RoleARN: "arn:aws:iam::111111111111:role/ci", Provider: gh, Subject: sub}
}

// TestOutOfOrder: attribution reads stored facts, so a call that arrived
// before the AssumeRoleWithWebIdentity that issued its key is attributed to
// the repo as soon as that record is stored and the timeline is read again.
func TestOutOfOrder(t *testing.T) {
	in := Input{OccurredAt: t0, Actor: ciCall("ASIAEXAMPLE1", "GitHubActions"), Write: true, Subjects: []string{"arn:aws:s3:::b"}}
	before := New(Options{}).Attribute(in)
	if before.Rule != RuleCIRole || before.Confidence != Medium || before.Path != PathCI {
		t.Fatalf("before the assume record: %+v", before)
	}
	after := New(Options{Sessions: []timeline.Session{ghSession("ASIAEXAMPLE1", "repo:example-org/infra:ref:refs/heads/main")}}).Attribute(in)
	if after.Rule != RuleGitHubOIDC || after.Confidence != High || after.Actor() != "example-org/infra@refs/heads/main" {
		t.Fatalf("after: %+v", after)
	}
	// A call dated before the session was issued is not joined; one dated
	// after it expired is, with a note (key ids are unique).
	early := in
	early.OccurredAt = t0.Add(-time.Hour)
	if r := New(Options{Sessions: []timeline.Session{ghSession("ASIAEXAMPLE1", "repo:o/r:ref:x")}}).Attribute(early); r.Rule != RuleCIRole {
		t.Errorf("a call before the issue joined: %+v", r)
	}
	late := in
	late.OccurredAt = t0.Add(3 * time.Hour)
	r := New(Options{Sessions: []timeline.Session{ghSession("ASIAEXAMPLE1", "repo:o/r:ref:x")}}).Attribute(late)
	if r.Rule != RuleGitHubOIDC || !strings.Contains(strings.Join(r.Evidence, " "), "after the session expired") {
		t.Errorf("late call: %+v", r)
	}
}

func TestRules(t *testing.T) {
	user := "arn:aws:iam::111111111111:user/deploy"
	sessions := []timeline.Session{
		ghSession("ASIAENV", "repo:example-org/app:environment:prod"),
		ghSession("ASIAIMM", "repo:example-org@10000001/app@20000002:ref:refs/heads/main"),
		{EventID: "w", Kind: timeline.SessionWebIdentity, AccessKeyID: "ASIAEKS", IssuedAt: t0, Provider: "arn:aws:iam::111111111111:oidc-provider/oidc.eks.example.com", Subject: "system:serviceaccount:ns:sa"},
		{EventID: "w2", Kind: timeline.SessionWebIdentity, AccessKeyID: "ASIANOSUB", IssuedAt: t0, Provider: "x"},
		{EventID: "s", Kind: timeline.SessionSAML, AccessKeyID: "ASIASAML", IssuedAt: t0, Provider: "https://idp.example.com", Subject: "ana@example.com"},
		{EventID: "s2", Kind: timeline.SessionSAML, AccessKeyID: "ASIASAMLNOSUB", IssuedAt: t0},
		{EventID: "f", Kind: timeline.SessionFederationToken, AccessKeyID: "ASIAFED", IssuedAt: t0, SessionARN: "arn:aws:sts::111111111111:federated-user/p",
			Caller: timeline.Actor{Type: "IAMUser", SourceIdentity: user}},
		{EventID: "a", Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIAFROMUNTAGGED", IssuedAt: t0, RoleARN: "arn:aws:iam::111111111111:role/r",
			Caller: timeline.Actor{Type: "IAMUser", SourceIdentity: "arn:aws:iam::111111111111:user/nobody"}},
		{EventID: "loop", Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIALOOP", IssuedAt: t0, RoleARN: "arn:aws:iam::111111111111:role/r",
			Caller: timeline.Actor{Type: "AssumedRole", AccessKeyID: "ASIALOOP", AssertedIdentity: "x"}},
	}
	eng := New(Options{Sessions: sessions, Owners: OwnerMap{user: "ana@example.com"}, PlatformRoleARNs: []string{"arn:aws:iam::111111111111:role/remediation-bot"}})
	cases := []struct {
		name   string
		actor  timeline.Actor
		kind   ActorKind
		id     string
		conf   Confidence
		rule   string
		reason string
	}{
		{"aws service", timeline.Actor{Type: "AWSService", SourceIdentity: "ecs-tasks.amazonaws.com"}, KindAutomation, "ecs-tasks.amazonaws.com", High, RuleAWSService, ""},
		{"root", timeline.Actor{Type: "Root", SourceIdentity: "arn:aws:iam::111111111111:root"}, KindRoot, "111111111111", High, RuleRoot, ""},
		{"platform", timeline.Actor{Type: "AssumedRole", IssuerARN: "arn:aws:iam::111111111111:role/remediation-bot", AssertedIdentity: "remediation-bot"}, KindPlatform, "remediation-bot", High, RulePlatformRole, ""},
		{"sso with onBehalfOf", timeline.Actor{Type: "AssumedRole", IssuerARN: "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/eu-west-1/AWSReservedSSO_Admin_0123", AssertedIdentity: "ana@example.com",
			OnBehalfOfUserID: "u1", IdentityStoreARN: "arn:aws:identitystore::111111111111:identitystore/d-0000000000"}, KindPerson, "ana@example.com", High, RuleSSOSession, ""},
		{"onBehalfOf proves without the reserved path", timeline.Actor{Type: "AssumedRole", OnBehalfOfUserID: "u2", IdentityStoreARN: "arn:aws:identitystore::111111111111:identitystore/d-0000000000"},
			KindPerson, "u2", High, RuleSSOSession, ""},
		{"lookalike sso role", timeline.Actor{Type: "AssumedRole", IssuerARN: "arn:aws:iam::111111111111:role/AWSReservedSSO_Admin_0123", AssertedIdentity: "ana@example.com"},
			KindUnknown, "", None, RuleUnattributed, ReasonSelfAssertedSession},
		{"oidc assume record", timeline.Actor{Type: "WebIdentityUser", IdentityProvider: gh, UserName: "repo:example-org/infra:ref:refs/heads/main"}, KindRepo, "example-org/infra", High, RuleGitHubOIDC, ""},
		{"oidc environment subject", ciCall("ASIAENV", "GitHubActions"), KindRepo, "example-org/app", High, RuleGitHubOIDC, ""},
		{"oidc immutable assume record", timeline.Actor{Type: "WebIdentityUser", IdentityProvider: gh, UserName: "repo:example-org@10000001/infra@20000001:ref:refs/heads/main"}, KindRepo, "example-org/infra", High, RuleGitHubOIDC, ""},
		{"oidc immutable session", ciCall("ASIAIMM", "GitHubActions"), KindRepo, "example-org/app", High, RuleGitHubOIDC, ""},
		{"other web identity", timeline.Actor{Type: "AssumedRole", AccessKeyID: "ASIAEKS"}, KindAutomation, "oidc.eks.example.com:system:serviceaccount:ns:sa", Medium, RuleWebIdentity, ""},
		{"web identity without subject", timeline.Actor{Type: "AssumedRole", AccessKeyID: "ASIANOSUB"}, KindUnknown, "", None, RuleUnattributed, ReasonNoRule},
		{"saml record", timeline.Actor{Type: "SAMLUser", IdentityProvider: "P", UserName: "ana@example.com"}, KindPerson, "ana@example.com", High, RuleSAMLSession, ""},
		{"saml session", timeline.Actor{Type: "AssumedRole", AccessKeyID: "ASIASAML"}, KindPerson, "ana@example.com", High, RuleSAMLSession, ""},
		{"saml without subject", timeline.Actor{Type: "AssumedRole", AccessKeyID: "ASIASAMLNOSUB"}, KindUnknown, "", None, RuleUnattributed, ReasonNoRule},
		{"federated via session", timeline.Actor{Type: "FederatedUser", AccessKeyID: "ASIAFED", IssuerARN: user}, KindPerson, "ana@example.com", Low, RuleIAMUserOwnerTag, ""},
		{"federated without session", timeline.Actor{Type: "FederatedUser", SourceIdentity: "arn:aws:sts::111111111111:federated-user/p", IssuerARN: user}, KindPerson, "ana@example.com", Low, RuleIAMUserOwnerTag, ""},
		{"iam user owner", timeline.Actor{Type: "IAMUser", SourceIdentity: user}, KindPerson, "ana@example.com", Low, RuleIAMUserOwnerTag, ""},
		{"iam user no owner", timeline.Actor{Type: "IAMUser", SourceIdentity: "arn:aws:iam::111111111111:user/nobody"}, KindUnknown, "", None, RuleUnattributed, ReasonIAMUserNoOwner},
		{"chain to untagged user", timeline.Actor{Type: "AssumedRole", AccessKeyID: "ASIAFROMUNTAGGED", AssertedIdentity: "ana@example.com"}, KindUnknown, "", None, RuleUnattributed, ReasonChainUnattributed},
		{"chain loop", timeline.Actor{Type: "AssumedRole", AccessKeyID: "ASIALOOP"}, KindUnknown, "", None, RuleUnattributed, ReasonChainTooDeep},
		{"session name convention", ciCall("ASIANONE", "gha@example-org@infra@0123abc"), KindRepo, "example-org/infra", Medium, RuleGitHubSessionName, ""},
		{"ci role by role seen", timeline.Actor{Type: "AssumedRole", IssuerARN: "arn:aws:iam::111111111111:role/ci", AssertedIdentity: "GitHubActions"}, KindAutomation, "arn:aws:iam::111111111111:role/ci", Medium, RuleCIRole, ""},
		{"cross account", timeline.Actor{Type: "AWSAccount", SourceIdentity: "222222222222"}, KindUnknown, "", None, RuleUnattributed, ReasonCrossAccount},
		{"no identity", timeline.Actor{}, KindUnknown, "", None, RuleUnattributed, ReasonNoIdentity},
		{"other type", timeline.Actor{Type: "IdentityCenterUser", SourceIdentity: "x"}, KindUnknown, "", None, RuleUnattributed, ReasonNoRule},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := eng.Attribute(Input{OccurredAt: t0, Actor: c.actor})
			if r.ActorKind != c.kind || r.ActorID != c.id || r.Confidence != c.conf || r.Rule != c.rule || r.Unattributed != c.reason {
				t.Errorf("got %+v", r)
			}
			if len(r.Evidence) == 0 || r.Path == "" || r.ManagedInCode != Unknown || r.PlannedInCode != No {
				t.Errorf("result fields %+v", r)
			}
		})
	}
	sso := eng.Attribute(Input{OccurredAt: t0, Actor: cases[3].actor})
	if !strings.HasPrefix(sso.PersonKey, "person:") {
		t.Errorf("person key %q", sso.PersonKey)
	}
}

// TestGitHubSubject: both subject forms give the same owner/repo; the
// immutable form (GitHub's default for repos created after 2026-07-15)
// also gives the numeric ids.
func TestGitHubSubject(t *testing.T) {
	for _, c := range []struct {
		sub  string
		want ghSubject
	}{
		{"repo:example-org/infra:ref:refs/heads/main", ghSubject{Repo: "example-org/infra", Ref: "refs/heads/main"}},
		{"repo:example-org@10000001/infra@20000001:ref:refs/heads/main", ghSubject{Repo: "example-org/infra", Ref: "refs/heads/main", OwnerID: "10000001", RepoID: "20000001"}},
		{"repo:o@1/r@2:environment:prod", ghSubject{Repo: "o/r", OwnerID: "1", RepoID: "2"}},
		{"repo:o/r:pull_request", ghSubject{Repo: "o/r"}},
	} {
		if got, ok := githubSubject(c.sub); !ok || got != c.want {
			t.Errorf("%q: %+v %v, want %+v", c.sub, got, ok, c.want)
		}
	}
	plain := webIdentity(gh, "repo:example-org/infra:ref:refs/heads/main", "how")
	imm := webIdentity(gh, "repo:example-org@10000001/infra@20000001:ref:refs/heads/main", "how")
	if plain.ActorID != imm.ActorID || plain.Ref != imm.Ref || imm.Confidence != High || imm.Rule != RuleGitHubOIDC {
		t.Errorf("plain %+v, immutable %+v", plain, imm)
	}
	if plain.OwnerID != "" || plain.RepoID != "" || imm.OwnerID != "10000001" || imm.RepoID != "20000001" {
		t.Errorf("ids: plain %q %q, immutable %q %q", plain.OwnerID, plain.RepoID, imm.OwnerID, imm.RepoID)
	}
	if !strings.Contains(strings.Join(imm.Evidence, " "), "owner id 10000001, repo id 20000001") {
		t.Errorf("immutable evidence %v", imm.Evidence)
	}
	env := webIdentity(gh, "repo:o@1/r@2:environment:prod", "how")
	if env.ActorID != "o/r" || env.Ref != "" || env.RepoID != "2" || !strings.Contains(strings.Join(env.Evidence, " "), "names no git ref") {
		t.Errorf("environment subject %+v", env)
	}
}

func TestFlags(t *testing.T) {
	idx := setIndex{"arn:aws:s3:::managed": "aws_s3_bucket.managed"}
	sso := timeline.Actor{Type: "AssumedRole", IssuerARN: "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_A_1", AssertedIdentity: "ana@example.com"}
	console := sso
	console.ConsoleSignal = timeline.ConsoleSessionCredential
	oldConsole := sso
	oldConsole.ConsoleSignal = timeline.ConsoleUserAgent
	tel := &Telemetry{}
	eng := New(Options{Managed: idx, Tel: tel, Sessions: []timeline.Session{ghSession("ASIACI", "repo:o/r:ref:refs/heads/main")}})
	cases := []struct {
		name      string
		in        Input
		clickops  bool
		managed   Tri
		planned   Tri
		path      string
		onCodeSet bool
	}{
		{"console on managed", Input{Actor: console, Write: true, Subjects: []string{"arn:aws:s3:::managed"}}, true, Yes, No, PathConsole, true},
		{"old console user agent", Input{Actor: oldConsole, Write: true, Subjects: []string{"arn:aws:s3:::other", "arn:aws:s3:::managed"}}, true, Yes, No, PathConsole, true},
		{"console read", Input{Actor: console, Subjects: nil}, false, Unknown, No, PathConsole, false},
		{"cli on unmanaged", Input{Actor: sso, Write: true, Subjects: []string{"arn:aws:s3:::other"}}, false, No, No, PathAPI, false},
		{"ci on managed", Input{Actor: ciCall("ASIACI", "GitHubActions"), Write: true, Subjects: []string{"arn:aws:s3:::managed"}}, false, Yes, Yes, PathCI, false},
		{"aws service", Input{Actor: timeline.Actor{Type: "AWSService", SourceIdentity: "s"}, Write: true}, false, Unknown, No, PathAWSService, false},
	}
	for _, c := range cases {
		c.in.OccurredAt = t0
		r := eng.Attribute(c.in)
		tel.CountWrite(&r)
		if r.ClickOps != c.clickops || r.ManagedInCode != c.managed || r.PlannedInCode != c.planned || r.Path != c.path || r.ClickOpsManaged() != c.onCodeSet {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
	ci := New(Options{}).Attribute(Input{Actor: ciCall("ASIAX", "GitHubActions"), Write: true, Subjects: []string{"arn:aws:s3:::managed"}})
	if ci.PlannedInCode != Unknown {
		t.Errorf("CI write without a state index: planned %s", ci.PlannedInCode)
	}
	snap := tel.Snapshot()
	if snap["totals"]["events"] != 6 || snap["totals"]["clickops"] != 2 || snap["totals"]["clickops_on_code"] != 2 ||
		snap["totals"]["planned_in_code"] != 1 || snap["rule"][RuleSSOSession] != 4 || snap["confidence"]["high"] != 6 || snap["totals"]["session_joins"] != 1 {
		t.Errorf("snapshot %v", snap)
	}
	var nilTel *Telemetry
	nilTel.CountWrite(&ci)
	if nilTel.Snapshot() != nil || len(TelemetryFields()) == 0 {
		t.Error("nil telemetry")
	}
	if len(Rules) != len(RuleDocs) {
		t.Errorf("%d rules, %d documented", len(Rules), len(RuleDocs))
	}
}

func TestInputOf(t *testing.T) {
	if in := InputOf(nil); in.Write || len(in.Subjects) != 0 {
		t.Errorf("empty %+v", in)
	}
	rows := []timeline.Row{{SourceTenant: "1", Subject: "a", Outcome: timeline.OutcomeFailure}, {Subject: "b", Outcome: timeline.OutcomeSuccess}}
	if in := InputOf(rows); !in.Write || len(in.Subjects) != 2 || in.Tenant != "1" {
		t.Errorf("%+v", in)
	}
	if NoState.Lookup(NoState{}, "1", "x").Known {
		t.Error("NoState knows")
	}
	if roleName("noslash") != "" || accountOf("x") != "x" || providerHost("p") != "p" {
		t.Error("helpers")
	}
	for _, bad := range []string{"repo:noslash:ref:x", "repo:o@x/r:ref:x", "repo:o@/r:ref:x", "repo:@1/r:ref:x", "repo:o/r@:ref:x"} {
		if s, ok := githubSubject(bad); ok {
			t.Errorf("%q parsed: %+v", bad, s)
		}
	}
	if r := webIdentity(gh, "workflow:x", "how"); r.Rule != RuleWebIdentity {
		t.Errorf("non-repo GitHub subject: %+v", r)
	}
}

// The platform role is matched on its registered ARN (design-v1 §6: "the
// platform's remediation role ARN is registered; CloudTrail events from it
// get actor_is_platform=true"). Drift-audit repro D10: a role named
// remediation-bot in a foreign account wrote to our bucket and was taken for
// the platform, because only the role name was compared. Synthetic ids.
func TestPlatformRoleByARN(t *testing.T) {
	const registered = "arn:aws:iam::111111111111:role/remediation-bot"
	eng := New(Options{PlatformRoleARNs: []string{registered}})
	session := func(issuer string) Input {
		return Input{Tenant: "111111111111", OccurredAt: t0, Write: true, Actor: timeline.Actor{Type: "AssumedRole",
			SourceIdentity: "arn:aws:sts::" + accountOf(issuer) + ":assumed-role/remediation-bot/fix-1", IssuerARN: issuer, AssertedIdentity: "fix-1"}}
	}
	got := eng.Attribute(session(registered))
	if got.ActorKind != KindPlatform || got.Rule != RulePlatformRole || !got.ActorIsPlatform || got.Confidence != High {
		t.Errorf("registered ARN: %+v, want the platform", got)
	}
	for _, issuer := range []string{
		"arn:aws:iam::333333333333:role/remediation-bot",     // same name, foreign account
		"arn:aws:iam::111111111111:role/ops/remediation-bot", // same name, another path
		"arn:aws:iam::111111111111:role/remediation-bot-2",
	} {
		if got := eng.Attribute(session(issuer)); got.Rule == RulePlatformRole || got.ActorIsPlatform {
			t.Errorf("%s: %+v, want not the platform", issuer, got)
		}
	}
	// No other rule sets the flag.
	if got := New(Options{}).Attribute(session(registered)); got.ActorIsPlatform {
		t.Errorf("no platform registered: %+v", got)
	}
	for _, bad := range []string{"remediation-bot", "arn:aws:iam::111111111111:user/remediation-bot", "arn:aws:s3:::remediation-bot"} {
		if _, err := PlatformRoleKey(bad); err == nil {
			t.Errorf("PlatformRoleKey(%q) accepted a value that is not a role ARN", bad)
		}
	}
}
