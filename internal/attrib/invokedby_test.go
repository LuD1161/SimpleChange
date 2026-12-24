package attrib

import (
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// stackSession is a role session CloudFormation uses to make a stack's
// calls: the record names the role session and invokedBy.
func stackSession(key string) timeline.Actor {
	return timeline.Actor{Type: "AssumedRole", SourceIdentity: "arn:aws:sts::111111111111:assumed-role/stackset-exec/sess-0001",
		IssuerARN: "arn:aws:iam::111111111111:role/stackset-exec", AssertedIdentity: "sess-0001", AccessKeyID: key,
		InvokedBy: "cloudformation.amazonaws.com"}
}

// TestViaCloudFormation: a change CloudFormation made with a role
// session's credentials says so, and stays exactly as unattributed (or as
// attributed) as it was: the service is never the actor and never raises
// the confidence.
func TestViaCloudFormation(t *testing.T) {
	in := Input{Tenant: "111111111111", OccurredAt: t0, Actor: stackSession("ASIASTACK1"), Write: true, Subjects: []string{"arn:aws:iam::111111111111:role/app"}}
	r := New(Options{}).Attribute(in)
	if r.Attributed() || r.Unattributed != ReasonSelfAssertedSession || r.Confidence != None {
		t.Fatalf("a CloudFormation change named an actor or changed the reason: %+v", r)
	}
	if r.InvokedBy != "cloudformation.amazonaws.com" || r.Path != PathAWSService {
		t.Fatalf("invoked_by %q, path %q", r.InvokedBy, r.Path)
	}
	ev := strings.Join(r.Evidence, "\n")
	for _, want := range []string{"made through CloudFormation", "userIdentity.invokedBy is cloudformation.amazonaws.com",
		"arn:aws:sts::111111111111:assumed-role/stackset-exec/sess-0001", "who started the CloudFormation operation is not in this record"} {
		if !strings.Contains(ev, want) {
			t.Errorf("evidence lacks %q:\n%s", want, ev)
		}
	}

	// Without invokedBy the same session is unattributed the same way, so
	// the field changes only the field, the path and the evidence.
	plain := in
	plain.Actor.InvokedBy = ""
	p := New(Options{}).Attribute(plain)
	if p.Unattributed != r.Unattributed || p.Confidence != r.Confidence || p.InvokedBy != "" || p.Path != PathAPI {
		t.Fatalf("plain: %+v", p)
	}

	// An Identity Center user whose credentials CloudFormation used keeps
	// the person, at the same confidence, with the service noted.
	sso := Input{OccurredAt: t0, Write: true, Actor: timeline.Actor{Type: "AssumedRole",
		SourceIdentity:   "arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/ana@example.com",
		IssuerARN:        "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef",
		AssertedIdentity: "ana@example.com", InvokedBy: "cloudformation.amazonaws.com"}}
	s := New(Options{}).Attribute(sso)
	if s.ActorID != "ana@example.com" || s.Confidence != High || s.Rule != RuleSSOSession || s.InvokedBy != "cloudformation.amazonaws.com" {
		t.Fatalf("sso via CloudFormation: %+v", s)
	}
	if !strings.Contains(strings.Join(s.Evidence, " "), "the actor is whose credentials the service used, not the service") {
		t.Errorf("evidence: %v", s.Evidence)
	}

	// A CI session whose call went through CloudFormation keeps path ci.
	ci := Input{OccurredAt: t0, Write: true, Actor: ciCall("ASIACI1", "GitHubActions")}
	ci.Actor.InvokedBy = "cloudformation.amazonaws.com"
	if c := New(Options{}).Attribute(ci); c.Path != PathCI || c.InvokedBy == "" {
		t.Fatalf("ci via CloudFormation: %+v", c)
	}
}

// TestViaServiceIgnoresNonServices: only an AWS service principal (or "AWS
// Internal") is read from invokedBy; an AWSService identity is the service
// already.
func TestViaServiceIgnoresNonServices(t *testing.T) {
	for _, v := range []string{"", "partner.example.com", "AWS Internal"} {
		in := Input{OccurredAt: t0, Actor: stackSession("ASIAX")}
		in.Actor.InvokedBy = v
		r := New(Options{}).Attribute(in)
		if want := v == "AWS Internal"; (r.InvokedBy != "") != want {
			t.Errorf("invokedBy %q: InvokedBy %q", v, r.InvokedBy)
		}
	}
	svc := New(Options{}).Attribute(Input{OccurredAt: t0, Actor: timeline.Actor{Type: "AWSService", SourceIdentity: "cloudformation.amazonaws.com",
		InvokedBy: "cloudformation.amazonaws.com"}})
	if svc.Rule != RuleAWSService || svc.InvokedBy != "" {
		t.Fatalf("aws service: %+v", svc)
	}
	if ServiceName("example.amazonaws.com") != "example.amazonaws.com" || ServiceName("AWS Internal") != "an AWS internal service" {
		t.Error("service names")
	}
}

// TestActorOfInvokedBy: the normalizer keeps invokedBy on the actor, except
// for an AWSService identity, whose service is its source identity.
func TestActorOfInvokedBy(t *testing.T) {
	rec := &cloudtrail.Record{EventTime: t0.Add(time.Second), UserIdentity: cloudtrail.UserIdentity{Type: "AssumedRole",
		ARN: "arn:aws:sts::111111111111:assumed-role/stackset-exec/sess-0001", InvokedBy: "cloudformation.amazonaws.com"}}
	if a, _ := normalize.ActorOf(rec); a.InvokedBy != "cloudformation.amazonaws.com" {
		t.Fatalf("assumed role: %+v", a)
	}
	rec.UserIdentity = cloudtrail.UserIdentity{Type: "AWSService", InvokedBy: "cloudformation.amazonaws.com"}
	if a, _ := normalize.ActorOf(rec); a.InvokedBy != "" || a.SourceIdentity != "cloudformation.amazonaws.com" {
		t.Fatalf("aws service: %+v", a)
	}
}

// TestAWSAccountCaller: an AWSAccount identity with invokedBy naming an AWS
// service is that service acting for the account (a StackSet assuming its
// execution role), not "another account"; a real cross-account caller
// keeps that wording and names the account whose logs would show who.
func TestAWSAccountCaller(t *testing.T) {
	svc := New(Options{}).Attribute(Input{OccurredAt: t0, Actor: timeline.Actor{Type: "AWSAccount",
		SourceIdentity: "cloudformation.amazonaws.com", InvokedBy: "cloudformation.amazonaws.com", AccountID: "222222222222"}})
	ev := strings.Join(svc.Evidence, "\n")
	if svc.Attributed() || svc.Unattributed != ReasonServiceForAccount || svc.InvokedBy != "cloudformation.amazonaws.com" || svc.Path != PathAWSService {
		t.Fatalf("service for account: %+v", svc)
	}
	if strings.Contains(ev, "another account") || !strings.Contains(ev, "the AWS service CloudFormation made the call for account 222222222222") ||
		!strings.Contains(ev, "who started the CloudFormation operation is not known") {
		t.Fatalf("evidence:\n%s", ev)
	}
	noAcct := awsAccount(&timeline.Actor{Type: "AWSAccount", InvokedBy: "cloudformation.amazonaws.com"})
	if !strings.Contains(noAcct.Evidence[0], "for an account the record does not name") {
		t.Errorf("no account: %v", noAcct.Evidence)
	}

	cross := New(Options{}).Attribute(Input{OccurredAt: t0, Actor: timeline.Actor{Type: "AWSAccount", SourceIdentity: "AIDAEXAMPLEPRINCIPAL", AccountID: "222222222222"}})
	ev = strings.Join(cross.Evidence, "\n")
	if cross.Unattributed != ReasonCrossAccount || cross.InvokedBy != "" || cross.Path != PathAPI ||
		!strings.Contains(ev, "another account (222222222222) made the call") || !strings.Contains(ev, "account 222222222222's own CloudTrail records would show who") {
		t.Fatalf("cross account: %+v", cross)
	}
	// An older stored actor without account_id: a principal id that is an
	// account id still names it; anything else keeps the old sentence.
	if r := awsAccount(&timeline.Actor{Type: "AWSAccount", SourceIdentity: "222222222222"}); len(r.Evidence) != 2 {
		t.Errorf("principal account: %v", r.Evidence)
	}
	if r := awsAccount(&timeline.Actor{Type: "AWSAccount", SourceIdentity: "AIDAEXAMPLE"}); len(r.Evidence) != 1 || !strings.Contains(r.Evidence[0], "another account (AIDAEXAMPLE)") {
		t.Errorf("unknown principal: %v", r.Evidence)
	}

	// The same AWSAccount caller on the AssumeRole that issued a session:
	// the change made with that session says the service, not "another
	// account", and stays unattributed.
	in := Input{OccurredAt: t0, Write: true, Actor: timeline.Actor{Type: "AssumedRole",
		SourceIdentity: "arn:aws:sts::111111111111:assumed-role/stackset-exec/sess-0002", IssuerARN: "arn:aws:iam::111111111111:role/stackset-exec",
		AssertedIdentity: "sess-0002", AccessKeyID: "ASIASTACK2"}}
	sess := timeline.Session{Tenant: "111111111111", EventID: "assume-stack", Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIASTACK2",
		IssuedAt: t0.Add(-time.Minute), Expires: t0.Add(time.Hour), RoleARN: "arn:aws:iam::111111111111:role/stackset-exec",
		SessionARN: "arn:aws:sts::111111111111:assumed-role/stackset-exec/sess-0002",
		Caller:     timeline.Actor{Type: "AWSAccount", SourceIdentity: "cloudformation.amazonaws.com", InvokedBy: "cloudformation.amazonaws.com", AccountID: "222222222222"}}
	r := New(Options{Sessions: []timeline.Session{sess}}).Attribute(in)
	ev = strings.Join(r.Evidence, "\n")
	if r.Attributed() || r.Unattributed != ReasonChainUnattributed || strings.Contains(ev, "another account") ||
		!strings.Contains(ev, "the AWS service CloudFormation made the call for account 222222222222") {
		t.Fatalf("chain to a StackSet: %+v", r)
	}
}

// TestActorOfAccountID: the account id is kept only for an AWSAccount
// identity, so every other row's stored facts are unchanged.
func TestActorOfAccountID(t *testing.T) {
	rec := &cloudtrail.Record{UserIdentity: cloudtrail.UserIdentity{Type: "AWSAccount", PrincipalID: "AIDAEXAMPLE", AccountID: "222222222222",
		InvokedBy: "cloudformation.amazonaws.com"}}
	if a, _ := normalize.ActorOf(rec); a.AccountID != "222222222222" || a.InvokedBy != "cloudformation.amazonaws.com" {
		t.Fatalf("aws account: %+v", a)
	}
	rec.UserIdentity = cloudtrail.UserIdentity{Type: "IAMUser", ARN: "arn:aws:iam::111111111111:user/u", AccountID: "111111111111"}
	if a, _ := normalize.ActorOf(rec); a.AccountID != "" {
		t.Fatalf("iam user: %+v", a)
	}
}
