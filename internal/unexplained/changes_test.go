package unexplained

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/attrib"
	"github.com/LuD1161/SimpleChange/internal/identity"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Two sessions of one role, with self-asserted session names, change two
// resources: nothing is attributed, yet both the role and each session can be
// followed by the ARN the record gives.
func TestChangesFollowIdentityWithoutOwner(t *testing.T) {
	ctx := context.Background()
	rs := mustRules(t)
	sess1 := timeline.Actor{SourceIdentity: "arn:aws:sts::111111111111:assumed-role/deploy/run-1", Type: "AssumedRole",
		AssertedIdentity: "run-1", IssuerARN: "arn:aws:iam::111111111111:role/pipelines/deploy"}
	sess2 := timeline.Actor{SourceIdentity: "arn:aws:sts::111111111111:assumed-role/deploy/run-2", Type: "AssumedRole",
		AssertedIdentity: "run-2"} // no issuer: the role's path is not in this record
	otherAcct := timeline.Actor{SourceIdentity: "arn:aws:sts::222222222222:assumed-role/deploy/run-1", Type: "AssumedRole"}
	bucket := "arn:aws:s3:::example-bucket"
	roleSubj := "arn:aws:iam::111111111111:role/app"
	r4 := row("e4", roleSubj, "iam_role", t0.Add(3*time.Minute), sess2)
	r4.SubjectPath = "/service/"
	r5 := row("e5", bucket, "s3_bucket", t0.Add(4*time.Minute), otherAcct)
	r5.SourceTenant = "222222222222"
	st := storeWith(t,
		row("e1", bucket, "s3_bucket", t0, sess1),
		row("e2", roleSubj, "iam_role", t0.Add(time.Minute), sess1),
		row("e3", bucket, "s3_bucket", t0.Add(2*time.Minute), sess2),
		r4, r5,
		row("e6", "arn:aws:s3:::unrelated", "s3_bucket", t0.Add(5*time.Minute), iamUser),
	)
	ix, err := Build(ctx, st, rs, "org-a", Engine{E: attrib.New(attrib.Options{})}, ConfidenceMedium)
	if err != nil {
		t.Fatal(err)
	}
	ids := func(p ChangePage) []string {
		var out []string
		for _, c := range p.Changes {
			out = append(out, c.ID)
		}
		return out
	}
	q := func(cq ChangeQuery) ChangePage {
		t.Helper()
		p, err := ix.Changes(cq)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	// The facts on each change come from the record.
	e1 := ix.Event("e1")[0]
	if e1.Actor.CallerARN != sess1.SourceIdentity || e1.Actor.RoleARN != "arn:aws:iam::111111111111:role/pipelines/deploy" ||
		e1.Actor.RolePathUnknown || e1.Actor.Identity != "aws:arn:aws:iam::111111111111:role/deploy" ||
		e1.Actor.IdentityKind != identity.KindAssumedRole || e1.ResourceARN != bucket {
		t.Fatalf("e1 identity = %+v resource %q", e1.Actor, e1.ResourceARN)
	}
	if e1.Attribution.ActorKind != ActorUnknown {
		t.Fatal("the engine must leave the change unattributed")
	}
	if e3 := ix.Event("e3")[0]; e3.Actor.RoleARN != "arn:aws:iam::111111111111:role/deploy" || !e3.Actor.RolePathUnknown {
		t.Fatalf("e3 role = %q unknown %v", e3.Actor.RoleARN, e3.Actor.RolePathUnknown)
	}
	if e4 := ix.Event("e4")[0]; e4.ResourceARN != "arn:aws:iam::111111111111:role/service/app" {
		t.Fatalf("e4 resource ARN = %q, want the path the create gave", e4.ResourceARN)
	}

	// The role, by its key, its name-only ARN, its ARN with a path, or a
	// session ARN never seen as a caller: both sessions, both resources,
	// newest first, and not the same role name in another account.
	all := []string{"e4", "e3", "e2", "e1"}
	for _, v := range []string{
		"aws:arn:aws:iam::111111111111:role/deploy",
		"arn:aws:iam::111111111111:role/deploy",
		"arn:aws:iam::111111111111:role/pipelines/deploy",
		"arn:aws:sts::111111111111:assumed-role/deploy/never-seen",
	} {
		if got := ids(q(ChangeQuery{Identity: v})); !slices.Equal(got, all) {
			t.Errorf("identity %q = %v, want %v", v, got, all)
		}
	}
	// One session.
	if got := ids(q(ChangeQuery{Identity: sess2.SourceIdentity})); !slices.Equal(got, []string{"e4", "e3"}) {
		t.Errorf("session run-2 = %v", got)
	}
	// Identity and resource together.
	if got := ids(q(ChangeQuery{Identity: "arn:aws:iam::111111111111:role/deploy", Resource: bucket})); !slices.Equal(got, []string{"e3", "e1"}) {
		t.Errorf("role on bucket = %v", got)
	}
	// A resource, by ARN, by entity key, by its ARN with an IAM path, across callers and accounts.
	if got := ids(q(ChangeQuery{Resource: bucket})); !slices.Equal(got, []string{"e5", "e3", "e1"}) {
		t.Errorf("bucket = %v", got)
	}
	if got := ids(q(ChangeQuery{Resource: "aws:" + bucket, Account: acct})); !slices.Equal(got, []string{"e3", "e1"}) {
		t.Errorf("bucket in 111111111111 = %v", got)
	}
	if got := ids(q(ChangeQuery{Resource: "arn:aws:iam::111111111111:role/service/app"})); !slices.Equal(got, []string{"e4", "e2"}) {
		t.Errorf("role with path = %v", got)
	}
	// Time window, and every change with no filter.
	if got := ids(q(ChangeQuery{Identity: "arn:aws:iam::111111111111:role/deploy", From: t0.Add(time.Minute), To: t0.Add(3 * time.Minute)})); !slices.Equal(got, []string{"e3", "e2"}) {
		t.Errorf("window = %v", got)
	}
	if p := q(ChangeQuery{}); p.Matched != 6 || len(p.Changes) != 6 {
		t.Errorf("all = %d %v", p.Matched, ids(p))
	}
	// Nothing matches.
	for _, cq := range []ChangeQuery{{Identity: "aws-account:999999999999"}, {Identity: "nobody"}, {Resource: "no-such-subject"}, {Resource: "arn:aws:s3:::missing"}} {
		if p := q(cq); p.Matched != 0 || len(p.Changes) != 0 {
			t.Errorf("%+v matched %v", cq, ids(p))
		}
	}

	// Paging: every change once, in order, Matched constant.
	var seen []string
	cur := ""
	for range 10 {
		p := q(ChangeQuery{Identity: "arn:aws:iam::111111111111:role/deploy", Limit: 3, Cursor: cur})
		if p.Matched != 4 {
			t.Fatalf("matched %d", p.Matched)
		}
		seen = append(seen, ids(p)...)
		if cur = p.NextCursor; cur == "" {
			break
		}
	}
	if !slices.Equal(seen, all) {
		t.Errorf("paged = %v", seen)
	}
	if _, err := ix.Changes(ChangeQuery{Cursor: "!!"}); !errors.Is(err, ErrBadCursor) {
		t.Errorf("bad cursor: %v", err)
	}
	if _, err := ix.Changes(ChangeQuery{Cursor: "e30"}); !errors.Is(err, ErrBadCursor) {
		t.Errorf("cursor without an id: %v", err)
	}
}

// A subject that is not an ARN (an access key) is found by its exact name.
func TestChangesResourceBySubject(t *testing.T) {
	ctx := context.Background()
	r := row("k1", "AKIAEXAMPLEKEY000001", "iam_access_key", t0, iamUser)
	r.EntityKey = "aws:AKIAEXAMPLEKEY000001"
	nr := row("n1", "arn:aws:simplechange:us-east-1:111111111111:no-rule/ec2.amazonaws.com/RebootInstances", "no_rule", t0, iamUser)
	ix, err := Build(ctx, storeWith(t, r, nr), mustRules(t), "org-a", Engine{E: attrib.New(attrib.Options{})}, ConfidenceMedium)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ix.Changes(ChangeQuery{Resource: "AKIAEXAMPLEKEY000001"})
	if err != nil || len(p.Changes) != 1 || p.Changes[0].ResourceARN != "" {
		t.Fatalf("access key = %+v, %v", p, err)
	}
	if c := ix.Event("n1")[0]; c.ResourceARN != "" {
		t.Fatalf("a no-rule subject is not an AWS ARN, got %q", c.ResourceARN)
	}
}
