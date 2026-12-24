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
