package attrib

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

const stackSessionARN = "arn:aws:sts::111111111111:assumed-role/stackset-exec/sess-0003"

// stackCall is a call one StackSet operation made with the execution
// role's session, signed with key.
func stackCall(key string, at time.Time) Input {
	return Input{Tenant: "111111111111", OccurredAt: at, Write: true, Actor: timeline.Actor{Type: "AssumedRole", SourceIdentity: stackSessionARN,
		IssuerARN: "arn:aws:iam::111111111111:role/stackset-exec", AssertedIdentity: "sess-0003", AccessKeyID: key,
		InvokedBy: "cloudformation.amazonaws.com"}}
}

// stackAssume is the AssumeRole that issued key for the execution role,
// called by CloudFormation for the administrator account.
func stackAssume(id, key string, issued time.Time, caller timeline.Actor) timeline.Session {
	return timeline.Session{Tenant: "111111111111", EventID: id, Kind: timeline.SessionAssumeRole, AccessKeyID: key,
		IssuedAt: issued, Expires: issued.Add(time.Hour), RoleARN: "arn:aws:iam::111111111111:role/stackset-exec",
		SessionName: "sess-0003", SessionARN: stackSessionARN, Caller: caller}
}

var stackSetCaller = timeline.Actor{Type: "AWSAccount", SourceIdentity: "cloudformation.amazonaws.com", InvokedBy: "cloudformation.amazonaws.com", AccountID: "222222222222"}

// TestStackSetSessionByARN is the StackSet case: DeleteStack
// and DeleteRole carry the same session ARN but different access keys, and
// only DeleteStack's AssumeRole was read. DeleteRole is now joined to that
// session by its ARN and says so; it stays unattributed, because the
// session's caller is CloudFormation acting for an account.
func TestStackSetSessionByARN(t *testing.T) {
	sess := []timeline.Session{stackAssume("assume-1", "ASIAKEYONE", t0.Add(-time.Minute), stackSetCaller)}
	tel := &Telemetry{}
	eng := New(Options{Sessions: sess, Tel: tel})
	delStack := eng.Attribute(stackCall("ASIAKEYONE", t0))
	delRole := eng.Attribute(stackCall("ASIAKEYTWO", t0.Add(10*time.Second)))
	for name, r := range map[string]Result{"DeleteStack": delStack, "DeleteRole": delRole} {
		ev := strings.Join(r.Evidence, "\n")
		if r.Attributed() || r.Unattributed != ReasonChainUnattributed || r.Confidence != None ||
			!strings.Contains(ev, "the AWS service CloudFormation made the call for account 222222222222") {
			t.Fatalf("%s: %+v", name, r)
		}
	}
	ev := strings.Join(delRole.Evidence, "\n")
	for _, want := range []string{"no session that issued access key ASIAKEYTWO was read", "the only session with its exact ARN " + stackSessionARN,
		"event assume-1", "access key ASIAKEYONE", "weaker than an access key join"} {
		if !strings.Contains(ev, want) {
			t.Errorf("DeleteRole evidence lacks %q:\n%s", want, ev)
		}
	}
	if strings.Contains(strings.Join(delStack.Evidence, " "), "exact ARN") {
		t.Errorf("DeleteStack joined by key but says ARN: %v", delStack.Evidence)
	}
	if tel.SessionARNJoins.Load() != 1 || tel.SessionARNLookups.Load() != 1 || tel.SessionARNAmbiguous.Load() != 0 {
		t.Errorf("telemetry: joins %d lookups %d ambiguous %d", tel.SessionARNJoins.Load(), tel.SessionARNLookups.Load(), tel.SessionARNAmbiguous.Load())
	}

	// Out of order: before the AssumeRole is stored the call is
	// self-asserted; once it is, the next read joins it.
	if r := New(Options{}).Attribute(stackCall("ASIAKEYTWO", t0)); r.Unattributed != ReasonSelfAssertedSession {
		t.Fatalf("before the assume record: %+v", r)
	}
}

// TestSessionByARNCapsAtLow: a session-ARN join to a session whose caller
// is proven still gives at most low confidence, under its own rule.
func TestSessionByARNCapsAtLow(t *testing.T) {
	person := timeline.Actor{Type: "AssumedRole",
		SourceIdentity:   "arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/ana@example.com",
		IssuerARN:        "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef",
		AssertedIdentity: "ana@example.com", AccessKeyID: "ASIAANA"}
	r := New(Options{Sessions: []timeline.Session{stackAssume("assume-1", "ASIAKEYONE", t0.Add(-time.Minute), person)}}).Attribute(stackCall("ASIAKEYTWO", t0))
	if r.ActorID != "ana@example.com" || r.Rule != RuleSessionARN || r.Confidence != Low || r.Path != PathAWSService {
		t.Fatalf("person by ARN: %+v", r)
	}
	if !strings.Contains(strings.Join(r.Evidence, " "), "joined by session ARN, not by access key, so at most low") {
		t.Errorf("evidence: %v", r.Evidence)
	}
	// Joined by the key itself it is role_chain at medium, as before.
	if k := New(Options{Sessions: []timeline.Session{stackAssume("assume-1", "ASIAKEYONE", t0.Add(-time.Minute), person)}}).Attribute(stackCall("ASIAKEYONE", t0)); k.Rule != RuleRoleChain || k.Confidence != Medium {
		t.Fatalf("by key: %+v", k)
	}
}

// TestSessionByARNNeedsOneValidCandidate: a reused session name never
// links a call to a guess.
func TestSessionByARNNeedsOneValidCandidate(t *testing.T) {
	two := []timeline.Session{stackAssume("assume-1", "ASIAKEYONE", t0.Add(-time.Minute), stackSetCaller),
		stackAssume("assume-2", "ASIAKEYTHREE", t0.Add(-2*time.Minute), stackSetCaller)}
	tel := &Telemetry{}
	r := New(Options{Sessions: two, Tel: tel}).Attribute(stackCall("ASIAKEYTWO", t0))
	if r.Attributed() || r.Unattributed != ReasonAmbiguousSessionARN || !strings.Contains(strings.Join(r.Evidence, " "), "2 sessions with the call's exact ARN") {
		t.Fatalf("two candidates: %+v", r)
	}
	if tel.SessionARNAmbiguous.Load() != 1 || tel.SessionARNJoins.Load() != 0 {
		t.Errorf("telemetry: %d ambiguous, %d joins", tel.SessionARNAmbiguous.Load(), tel.SessionARNJoins.Load())
	}

	// An expired session is not a candidate: with one live one, it joins.
	expired := stackAssume("assume-old", "ASIAKEYOLD", t0.Add(-3*time.Hour), stackSetCaller)
	live := stackAssume("assume-1", "ASIAKEYONE", t0.Add(-time.Minute), stackSetCaller)
	if r := New(Options{Sessions: []timeline.Session{expired, live}}).Attribute(stackCall("ASIAKEYTWO", t0)); !strings.Contains(strings.Join(r.Evidence, " "), "event assume-1") {
		t.Fatalf("expired plus live: %+v", r)
	}
	// Only an expired session: no join, the result is as without one.
	if r := New(Options{Sessions: []timeline.Session{expired}}).Attribute(stackCall("ASIAKEYTWO", t0)); r.Unattributed != ReasonSelfAssertedSession {
		t.Fatalf("only expired: %+v", r)
	}
	// A session issued after the call (beyond skew) is not a candidate.
	future := stackAssume("assume-later", "ASIAKEYLATER", t0.Add(time.Hour), stackSetCaller)
	if r := New(Options{Sessions: []timeline.Session{future}}).Attribute(stackCall("ASIAKEYTWO", t0)); r.Unattributed != ReasonSelfAssertedSession {
		t.Fatalf("future: %+v", r)
	}
	// A session with no recorded expiration is never joined, but counts
	// toward ambiguity.
	noExp := live
	noExp.EventID, noExp.AccessKeyID, noExp.Expires = "assume-noexp", "ASIAKEYNOEXP", time.Time{}
	r = New(Options{Sessions: []timeline.Session{noExp}}).Attribute(stackCall("ASIAKEYTWO", t0))
	if r.Unattributed != ReasonSelfAssertedSession || !strings.Contains(strings.Join(r.Evidence, " "), "gives no expiration") {
		t.Fatalf("no expiration: %+v", r)
	}
	if r := New(Options{Sessions: []timeline.Session{noExp, live}}).Attribute(stackCall("ASIAKEYTWO", t0)); r.Unattributed != ReasonAmbiguousSessionARN {
		t.Fatalf("no expiration plus live: %+v", r)
	}
	// Another session ARN never matches.
	other := live
	other.SessionARN = "arn:aws:sts::111111111111:assumed-role/stackset-exec/sess-9999"
	if r := New(Options{Sessions: []timeline.Session{other}}).Attribute(stackCall("ASIAKEYTWO", t0)); r.Unattributed != ReasonSelfAssertedSession {
		t.Fatalf("other ARN: %+v", r)
	}
	// An attributed result without a key join (a GitHub OIDC CI role) is
	// not replaced by an ARN match.
	ci := Input{OccurredAt: t0, Actor: ciCall("ASIACIMISS", "GitHubActions")}
	ciSess := ghSession("ASIACIOTHER", "repo:example-org/app:ref:refs/heads/main")
	ciSess.SessionARN = ci.Actor.SourceIdentity
	if r := New(Options{Sessions: []timeline.Session{ciSess}}).Attribute(ci); r.Rule != RuleCIRole {
		t.Fatalf("ci role: %+v", r)
	}
}

// TestSessionByARNFromStore: NewForStore looks sessions up by ARN in the
// store, and a lookup error fails the read.
func TestSessionByARNFromStore(t *testing.T) {
	ctx := context.Background()
	m := store.NewMemory()
	if err := m.PutSession(ctx, "o", stackAssume("assume-1", "ASIAKEYONE", t0.Add(-time.Minute), stackSetCaller)); err != nil {
		t.Fatal(err)
	}
	eng, err := NewForStore(ctx, m, "o", Options{})
	if err != nil {
		t.Fatal(err)
	}
	if r := eng.Attribute(stackCall("ASIAKEYTWO", t0)); !strings.Contains(strings.Join(r.Evidence, " "), "event assume-1") {
		t.Fatalf("store join: %+v", r)
	}
	bad, err := NewForStore(ctx, arnLookupFails{m}, "o", Options{})
	if err != nil {
		t.Fatal(err)
	}
	bad.Attribute(stackCall("ASIAKEYTWO", t0))
	if bad.Err() == nil {
		t.Fatal("an ARN lookup error was not kept")
	}
}

type arnLookupFails struct{ *store.Memory }

func (arnLookupFails) SessionsByARN(context.Context, string, string, time.Time, time.Time) ([]timeline.Session, error) {
	return nil, errors.New("down")
}
