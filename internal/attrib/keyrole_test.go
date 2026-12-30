package attrib

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// The key join checks the session's role against the call's: an AWS access
// key ID can appear again on a later, unrelated session, so a session of
// another role never names the caller.

const (
	krProvider = "arn:aws:iam::111111111111:oidc-provider/oidc.example.com/id/EXAMPLE"
	krAppRole  = "arn:aws:iam::111111111111:role/app-role"
	krCIRole   = "arn:aws:iam::111111111111:role/ci-role"
	krCIARN    = "arn:aws:sts::111111111111:assumed-role/ci-role/build-job"
)

var krDay1 = time.Date(2026, 10, 24, 10, 0, 0, 0, time.UTC)

// krWeb is an AssumeRoleWithWebIdentity that issued key for role, with the
// given session ARN and token subject, valid for an hour.
func krWeb(id, key, role, sessionARN, subject string, issued time.Time) timeline.Session {
	return timeline.Session{Tenant: "111111111111", EventID: id, Kind: timeline.SessionWebIdentity, AccessKeyID: key,
		IssuedAt: issued, Expires: issued.Add(time.Hour), RoleARN: role, SessionARN: sessionARN,
		Provider: krProvider, Subject: subject}
}

// krRepro is the case: day 1 issues key K to app-role; day 2 issues another
// key to ci-role; a day-2 call by ci-role is signed with K.
func krRepro() (app, ci timeline.Session, call Input) {
	app = krWeb("app-day1", "ASIAEXAMPLEREUSED01", krAppRole, "arn:aws:sts::111111111111:assumed-role/app-role/app", "app-subject", krDay1)
	day2 := krDay1.Add(26 * time.Hour)
	ci = krWeb("ci-day2", "ASIAEXAMPLECIJOB001", krCIRole, krCIARN, "ci-subject", day2)
	call = Input{Tenant: "111111111111", OccurredAt: day2.Add(10 * time.Minute), Write: true,
		Actor: timeline.Actor{Type: "AssumedRole", SourceIdentity: krCIARN, IssuerARN: krCIRole, AssertedIdentity: "build-job", AccessKeyID: "ASIAEXAMPLEREUSED01"}}
	return app, ci, call
}

// 1. The session of another role that once held the key is set aside; the
// call is found through its own session ARN, at low confidence, and the
// evidence says why the key was not joined.
func TestKeyJoinRejectsSessionOfAnotherRole(t *testing.T) {
	app, ci, call := krRepro()
	tel := &Telemetry{}
	r := New(Options{Tel: tel, Sessions: []timeline.Session{app, ci}}).Attribute(call)
	if !strings.Contains(r.ActorID, "ci-subject") || r.Confidence != Low || r.Rule != RuleSessionARN {
		t.Fatalf("got %s %q %s %s, want ci-subject at low by %s:\n%s", r.ActorKind, r.ActorID, r.Confidence, r.Rule, RuleSessionARN, strings.Join(r.Evidence, "\n"))
	}
	ev := strings.Join(r.Evidence, "\n")
	if strings.Contains(ev, "app-subject") || strings.Contains(r.ActorID, "app-subject") {
		t.Errorf("the other role's subject leaked into the result:\n%s", ev)
	}
	for _, want := range []string{"access key ASIAEXAMPLEREUSED01 was also issued by", "event app-day1", "for the role " + krAppRole,
		"made by the role " + krCIRole, "no session of the call's role that issued access key ASIAEXAMPLEREUSED01 was read"} {
		if !strings.Contains(ev, want) {
			t.Errorf("evidence lacks %q:\n%s", want, ev)
		}
	}
	if tel.SessionRoleMismatches.Load() != 1 || tel.SessionJoins.Load() != 0 || tel.SessionMisses.Load() != 1 {
		t.Errorf("telemetry: role mismatches %d joins %d misses %d", tel.SessionRoleMismatches.Load(), tel.SessionJoins.Load(), tel.SessionMisses.Load())
	}
}

// 2. A late call by the same role is still joined, with the late note.
func TestKeyJoinSameRoleLateCallStillJoins(t *testing.T) {
	app, _, _ := krRepro()
	call := Input{Tenant: "111111111111", OccurredAt: krDay1.Add(3 * time.Hour), Write: true,
		Actor: timeline.Actor{Type: "AssumedRole", SourceIdentity: app.SessionARN, IssuerARN: krAppRole, AccessKeyID: app.AccessKeyID}}
	tel := &Telemetry{}
	r := New(Options{Tel: tel, Sessions: []timeline.Session{app}}).Attribute(call)
	ev := strings.Join(r.Evidence, "\n")
	if !strings.Contains(r.ActorID, "app-subject") || r.Confidence != Medium || r.Rule != RuleWebIdentity ||
		!strings.Contains(ev, "after the session expired") {
		t.Fatalf("got %q %s %s:\n%s", r.ActorID, r.Confidence, r.Rule, ev)
	}
	if tel.SessionRoleMismatches.Load() != 0 || tel.SessionJoins.Load() != 1 {
		t.Errorf("telemetry: role mismatches %d joins %d", tel.SessionRoleMismatches.Load(), tel.SessionJoins.Load())
	}
}

// 3. Whether the old session is still stored (cleanup has not run) or not
// changes nothing but the note about it: the actor, confidence and rule are
// the same.
func TestKeyJoinAnswerDoesNotDependOnCleanup(t *testing.T) {
	app, ci, call := krRepro()
	with := New(Options{Sessions: []timeline.Session{app, ci}}).Attribute(call)
	without := New(Options{Sessions: []timeline.Session{ci}}).Attribute(call)
	strip := func(r Result) Result {
		r.Evidence = nil
		r.walk = walkCounts{}
		return r
	}
	if !reflect.DeepEqual(strip(with), strip(without)) {
		t.Fatalf("results differ:\nwith    %+v\nwithout %+v", strip(with), strip(without))
	}
	// Apart from the note naming the session set aside and the narrowed
	// miss wording, the evidence is the same too.
	norm := func(ev []string) string {
		var out []string
		for _, e := range ev {
			if strings.Contains(e, "was also issued by") {
				continue
			}
			out = append(out, strings.ReplaceAll(e, "no session of the call's role that issued", "no session that issued"))
		}
		return strings.Join(out, "\n")
	}
	if a, b := norm(with.Evidence), norm(without.Evidence); a != b {
		t.Errorf("evidence differs:\nwith:\n%s\nwithout:\n%s", a, b)
	}
}

// 4. In a role chain, a reused key at the second hop is not joined either:
// the hop's caller is checked against the session that hop's key names.
func TestKeyJoinRoleChainHopRejectsAnotherRole(t *testing.T) {
	const (
		deployRole = "arn:aws:iam::111111111111:role/deploy"
		deployARN  = "arn:aws:sts::111111111111:assumed-role/deploy/run-1"
		hopARN     = "arn:aws:sts::111111111111:assumed-role/ci-role/hop"
	)
	day2 := krDay1.Add(26 * time.Hour)
	old := krWeb("app-day1", "ASIAEXAMPLEHOPKEY01", krAppRole, "arn:aws:sts::111111111111:assumed-role/app-role/app", "app-subject", krDay1)
	assume := timeline.Session{Tenant: "111111111111", EventID: "assume-deploy", Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIAEXAMPLEDEPLOY01",
		IssuedAt: day2, Expires: day2.Add(time.Hour), RoleARN: deployRole, SessionARN: deployARN, SessionName: "run-1",
		Caller: timeline.Actor{Type: "AssumedRole", SourceIdentity: hopARN, IssuerARN: krCIRole, AssertedIdentity: "hop", AccessKeyID: "ASIAEXAMPLEHOPKEY01"}}
	call := Input{Tenant: "111111111111", OccurredAt: day2.Add(5 * time.Minute), Write: true,
		Actor: timeline.Actor{Type: "AssumedRole", SourceIdentity: deployARN, IssuerARN: deployRole, AssertedIdentity: "run-1", AccessKeyID: "ASIAEXAMPLEDEPLOY01"}}
	r := New(Options{Sessions: []timeline.Session{old, assume}}).Attribute(call)
	ev := strings.Join(r.Evidence, "\n")
	if r.Attributed() || r.Unattributed != ReasonChainUnattributed || strings.Contains(ev, "app-subject") {
		t.Fatalf("got %s %q %s (%s):\n%s", r.ActorKind, r.ActorID, r.Confidence, r.Unattributed, ev)
	}
	if !strings.Contains(ev, "access key ASIAEXAMPLEHOPKEY01 was also issued by") {
		t.Errorf("evidence does not explain the hop:\n%s", ev)
	}
	// Control: with the hop's own session stored, the chain resolves.
	hop := krWeb("ci-hop", "ASIAEXAMPLEHOPKEY01", krCIRole, hopARN, "ci-subject", day2.Add(-time.Minute))
	if r := New(Options{Sessions: []timeline.Session{old, hop, assume}}).Attribute(call); !strings.Contains(r.ActorID, "ci-subject") || r.Rule != RuleRoleChain {
		t.Errorf("control: got %q %s %s:\n%s", r.ActorID, r.Confidence, r.Rule, strings.Join(r.Evidence, "\n"))
	}
}

// 5. ServiceAccount and Attribute use the same join: for the reused key
// neither names the other role's account, and for the call's own key both
// name its account.
func TestKeyJoinServiceAccountAgreesWithAttribute(t *testing.T) {
	const sub = "system:serviceaccount:build:runner"
	app, _, call := krRepro()
	app.Subject = "system:serviceaccount:payments:api"
	day2 := krDay1.Add(26 * time.Hour)
	ci := krWeb("ci-day2", "ASIAEXAMPLECIJOB001", krCIRole, krCIARN, sub, day2)
	e := New(Options{Sessions: []timeline.Session{app, ci}})

	r := e.Attribute(call)
	if sa := e.ServiceAccount(&call.Actor, call.OccurredAt); sa != "" || strings.Contains(r.ActorID, "payments") || r.Confidence != Low {
		t.Errorf("reused key: ServiceAccount %q, Attribute %q at %s", sa, r.ActorID, r.Confidence)
	}
	own := call
	own.Actor.AccessKeyID = ci.AccessKeyID
	r = e.Attribute(own)
	want := "oidc.example.com/id/EXAMPLE:" + sub
	if sa := e.ServiceAccount(&own.Actor, own.OccurredAt); sa != want || !strings.Contains(r.ActorID, sub) || r.Confidence != Medium {
		t.Errorf("own key: ServiceAccount %q (want %q), Attribute %q at %s", sa, want, r.ActorID, r.Confidence)
	}
}

// 6. The role comparison ignores the role path, which an AssumeRole request
// may leave out, and letter case, which IAM role names do not distinguish.
func TestKeyJoinRolePathAndCase(t *testing.T) {
	for _, tc := range []struct{ name, sessionRole, issuer string }{
		{"path on both", "arn:aws:iam::111111111111:role/teams/app-role", "arn:aws:iam::111111111111:role/teams/app-role"},
		{"path only on the issuer", "arn:aws:iam::111111111111:role/app-role", "arn:aws:iam::111111111111:role/teams/app-role"},
		{"different case", "arn:aws:iam::111111111111:role/App-Role", "arn:aws:iam::111111111111:role/app-role"},
	} {
		s := krWeb("e1", "ASIAEXAMPLEPATH0001", tc.sessionRole, "arn:aws:sts::111111111111:assumed-role/app-role/app", "app-subject", t0)
		call := Input{Tenant: "111111111111", OccurredAt: t0.Add(time.Minute), Write: true,
			Actor: timeline.Actor{Type: "AssumedRole", SourceIdentity: s.SessionARN, IssuerARN: tc.issuer, AccessKeyID: s.AccessKeyID}}
		if r := New(Options{Sessions: []timeline.Session{s}}).Attribute(call); !strings.Contains(r.ActorID, "app-subject") || r.Confidence != Medium {
			t.Errorf("%s: got %q %s %s", tc.name, r.ActorID, r.Confidence, r.Rule)
		}
	}
	for _, tc := range []struct{ role, issuer string }{
		{"arn:aws:iam::111111111111:role/app-role", "arn:aws:iam::111111111111:role/ci-role"},
		{"arn:aws:iam::111111111111:role/app-role", "arn:aws:iam::222222222222:role/app-role"},
	} {
		if sameRole(tc.role, tc.issuer) {
			t.Errorf("sameRole(%q, %q) = true", tc.role, tc.issuer)
		}
	}
}

// 7. A session that assumes no role (GetSessionToken) is joined by key as
// before: there is no role to compare.
func TestKeyJoinSessionWithoutRole(t *testing.T) {
	user := timeline.Actor{Type: "IAMUser", SourceIdentity: "arn:aws:iam::111111111111:user/ana", IssuerARN: "", AccessKeyID: "AKIAEXAMPLEANA00001"}
	s := timeline.Session{Tenant: "111111111111", EventID: "token", Kind: timeline.SessionToken, AccessKeyID: "ASIAEXAMPLETOKEN001",
		IssuedAt: t0, Expires: t0.Add(time.Hour), Caller: user}
	call := Input{Tenant: "111111111111", OccurredAt: t0.Add(time.Minute), Write: true,
		Actor: timeline.Actor{Type: "AssumedRole", SourceIdentity: "arn:aws:sts::111111111111:assumed-role/app-role/x", IssuerARN: krAppRole, AccessKeyID: s.AccessKeyID}}
	tel := &Telemetry{}
	r := New(Options{Tel: tel, Sessions: []timeline.Session{s}}).Attribute(call)
	if tel.SessionJoins.Load() != 1 || tel.SessionRoleMismatches.Load() != 0 || strings.Contains(strings.Join(r.Evidence, " "), "was also issued by") {
		t.Fatalf("not joined by key: joins %d mismatches %d, %+v", tel.SessionJoins.Load(), tel.SessionRoleMismatches.Load(), r)
	}
	if !strings.Contains(strings.Join(r.Evidence, " "), "event token") {
		t.Errorf("evidence does not name the GetSessionToken session: %v", r.Evidence)
	}
}

// 8. When the key appears on a newer session of another role and an older
// session of the call's role, the call's role wins.
func TestKeyJoinPrefersCallRoleOverNewerOtherRole(t *testing.T) {
	right := krWeb("right", "ASIAEXAMPLEBOTH0001", krCIRole, krCIARN, "ci-subject", t0)
	wrong := krWeb("wrong", "ASIAEXAMPLEBOTH0001", krAppRole, "arn:aws:sts::111111111111:assumed-role/app-role/app", "app-subject", t0.Add(10*time.Minute))
	call := Input{Tenant: "111111111111", OccurredAt: t0.Add(20 * time.Minute), Write: true,
		Actor: timeline.Actor{Type: "AssumedRole", SourceIdentity: krCIARN, IssuerARN: krCIRole, AccessKeyID: "ASIAEXAMPLEBOTH0001"}}
	r := New(Options{Sessions: []timeline.Session{wrong, right}}).Attribute(call)
	ev := strings.Join(r.Evidence, "\n")
	if !strings.Contains(r.ActorID, "ci-subject") || r.Confidence != Medium || !strings.Contains(ev, "event right") || strings.Contains(ev, "app-subject") {
		t.Fatalf("got %q %s %s:\n%s", r.ActorID, r.Confidence, r.Rule, ev)
	}
}
