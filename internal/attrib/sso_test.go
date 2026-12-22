package attrib

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

const (
	ssoIssuer = "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_ExampleProbe_0123456789abcdef"
	ssoUser   = "7e570000-0000-4000-8000-000000000204"
)

// ssoActor is a call from an Identity Center session created at created.
func ssoActor(created time.Time, console string) timeline.Actor {
	return timeline.Actor{Type: "AssumedRole", SourceIdentity: "arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_ExampleProbe_0123456789abcdef/probe.tester@example.com",
		AssertedIdentity: "probe.tester@example.com", IssuerARN: ssoIssuer, OnBehalfOfUserID: ssoUser,
		IdentityStoreARN: "arn:aws:identitystore::222222222222:identitystore/d-2222222222", AccessKeyID: "ASIAEXAMPLE000000301",
		ConsoleSignal: console, SessionCreatedAt: created}
}

func signInFact(id, kind string, at time.Time) timeline.Session {
	return timeline.Session{Tenant: "222222222222", EventID: id, Kind: kind, IssuedAt: at, Subject: ssoUser,
		AccessKeyID: timeline.SSOSignInKey("111111111111", "ExampleProbe", ssoUser)}
}

func TestSSOSignInJoin(t *testing.T) {
	created := t0
	write := func(e *Engine, created time.Time, console string) Result {
		return e.Attribute(Input{Tenant: "111111111111", OccurredAt: created.Add(time.Minute), Actor: ssoActor(created, console), Write: true,
			Subjects: []string{"arn:aws:s3:::example-probe"}})
	}
	cases := []struct {
		name      string
		facts     []timeline.Session
		console   string
		clickops  bool
		evidence  string
		telemetry string
	}{
		{"federate a second before", []timeline.Session{signInFact("f", timeline.SessionSSOFederate, created.Add(-time.Second))}, "", true, "IAM Identity Center logged Federate,", "sso_sessions_joined_federate"},
		{"federate at the window's edge", []timeline.Session{signInFact("f", timeline.SessionSSOFederate, created.Add(SSOSignInWindow))}, "", true, "logged Federate", "sso_sessions_joined_federate"},
		{"federate outside the window", []timeline.Session{signInFact("f", timeline.SessionSSOFederate, created.Add(-SSOSignInWindow-time.Second))}, "", false, "", "sso_sessions_unjoined"},
		{"get role credentials", []timeline.Session{signInFact("g", timeline.SessionSSORoleCredentials, created.Add(-time.Second))}, "", false, "logged GetRoleCredentials,", "sso_sessions_joined_get_role_credentials"},
		{"get role credentials keeps the record's console signal", []timeline.Session{signInFact("g", timeline.SessionSSORoleCredentials, created)}, timeline.ConsoleReferrer, true, "logged GetRoleCredentials,", "sso_sessions_joined_get_role_credentials"},
		{"nearest of one kind wins", []timeline.Session{signInFact("f1", timeline.SessionSSOFederate, created.Add(-4*time.Second)), signInFact("f2", timeline.SessionSSOFederate, created.Add(-time.Second))}, "", true, "event f2 ", "sso_sessions_joined_federate"},
		{"both kinds: ambiguous", []timeline.Session{signInFact("f", timeline.SessionSSOFederate, created.Add(-time.Second)), signInFact("g", timeline.SessionSSORoleCredentials, created.Add(2*time.Second))}, "", false, "both Federate and GetRoleCredentials", "sso_sessions_ambiguous"},
		{"no management trail", nil, "", false, "", "sso_sessions_unjoined"},
		{"no management trail, console record", nil, timeline.ConsoleSessionCredential, true, "", "sso_sessions_unjoined"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := store.NewMemory()
			for _, f := range c.facts {
				if err := m.PutSession(ctx, "o", f); err != nil {
					t.Fatal(err)
				}
			}
			tel := &Telemetry{}
			byStore, err := NewForStore(ctx, m, "o", Options{Tel: tel})
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range []*Engine{byStore, New(Options{Sessions: c.facts})} {
				r := write(e, created, c.console)
				if r.ClickOps != c.clickops || (r.Path == PathConsole) != c.clickops || r.Rule != RuleSSOSession {
					t.Errorf("clickops %v path %s rule %s, want clickops %v", r.ClickOps, r.Path, r.Rule, c.clickops)
				}
				joined := strings.Join(r.Evidence, "\n")
				if c.evidence != "" && !strings.Contains(joined, c.evidence) {
					t.Errorf("evidence lacks %q:\n%s", c.evidence, joined)
				}
				if c.evidence == "" && strings.Contains(joined, "IAM Identity Center logged") {
					t.Errorf("unexpected sign-in evidence:\n%s", joined)
				}
			}
			// A second call of the same session is answered from the cache.
			write(byStore, created, c.console)
			totals := tel.Snapshot()["totals"]
			sum := totals["sso_sessions_joined_federate"] + totals["sso_sessions_joined_get_role_credentials"] + totals["sso_sessions_unjoined"] + totals["sso_sessions_ambiguous"]
			if totals[c.telemetry] != 1 || sum != 1 || totals["session_lookups"] != 1 {
				t.Errorf("telemetry %v", totals)
			}
		})
	}
}

// TestSSOSignInSkipped: only an Identity Center session with a creation
// time is looked up; a failed call joined to Federate is on the console
// path but is not ClickOps.
func TestSSOSignInSkipped(t *testing.T) {
	facts := []timeline.Session{signInFact("f", timeline.SessionSSOFederate, t0)}
	tel := &Telemetry{}
	e := New(Options{Sessions: facts, Tel: tel})
	for _, a := range []timeline.Actor{
		ssoActor(time.Time{}, ""),
		func() timeline.Actor { a := ssoActor(t0, ""); a.OnBehalfOfUserID = ""; return a }(),
		func() timeline.Actor {
			a := ssoActor(t0, "")
			a.IssuerARN = "arn:aws:iam::111111111111:role/AWSReservedSSO_ExampleProbe_0123456789abcdef"
			return a
		}(),
	} {
		if r := e.Attribute(Input{Actor: a, Write: true}); r.ClickOps {
			t.Errorf("%+v: clickops", a)
		}
	}
	if n := tel.SessionLookups.Load(); n != 0 {
		t.Errorf("%d lookups", n)
	}
	r := e.Attribute(Input{Actor: ssoActor(t0, ""), Write: false})
	if r.ClickOps || r.Path != PathConsole || !strings.Contains(strings.Join(r.Evidence, "\n"), "changed nothing") {
		t.Errorf("failed call: %+v", r)
	}
	var nilTel *Telemetry
	nilTel.ssoSession(ssoJoinedFederate)
}

// TestSSOSignInLookupError: a failed sign-in lookup is kept for Err and
// reads as unjoined.
func TestSSOSignInLookupError(t *testing.T) {
	e := New(Options{})
	e.lookup = func(string, time.Time, time.Time) ([]timeline.Session, error) { return nil, errors.New("store down") }
	if r := e.Attribute(Input{Actor: ssoActor(t0, ""), Write: true}); r.ClickOps {
		t.Error("clickops")
	}
	if e.Err() == nil {
		t.Error("the lookup error is lost")
	}
}

func TestJoinSignInIgnoresOtherKinds(t *testing.T) {
	other := signInFact("x", timeline.SessionAssumeRole, t0)
	if si, outcome := joinSignIn([]timeline.Session{other}, t0, "111111111111", "ExampleProbe"); si.kind != "" || outcome != ssoUnjoined {
		t.Errorf("%+v %s", si, outcome)
	}
}
