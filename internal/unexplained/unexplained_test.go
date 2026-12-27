package unexplained

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/attrib"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

const acct = "111111111111"

var t0 = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)

func row(id, subject, entityType string, at time.Time, actor timeline.Actor) timeline.Row {
	return timeline.Row{
		OrgID: "org-a", Subject: subject, EntityKey: "aws:" + subject, EntityType: entityType,
		Source: timeline.SourceCloudTrail, SourceTenant: acct, SourceRegion: "us-east-1", SourceEventID: id,
		EventClass: "management", OccurredAt: at, Outcome: timeline.OutcomeSuccess, Action: "update",
		SourceAction: "PutBucketPolicy", Changed: []timeline.Changed{{Path: "bucketPolicy"}}, Actor: actor,
		NormalizerVersion: "aws.cloudtrail/v1",
	}
}

var (
	sso = timeline.Actor{SourceIdentity: "arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_Admin_0a1b/ana@example.com",
		Type: "AssumedRole", AssertedIdentity: "ana@example.com", IssuerARN: "arn:aws:iam::111111111111:role/AWSReservedSSO_Admin_0a1b",
		OnBehalfOfUserID: "11111111-2222-3333-4444-555555555555", IdentityStoreARN: "arn:aws:identitystore::111111111111:identitystore/d-0000000000"}
	selfAsserted = timeline.Actor{SourceIdentity: "arn:aws:sts::111111111111:assumed-role/ops/bo@example.com",
		Type: "AssumedRole", AssertedIdentity: "bo@example.com", IssuerARN: "arn:aws:iam::111111111111:role/ops"}
	iamUser = timeline.Actor{SourceIdentity: "arn:aws:iam::111111111111:user/deploy", Type: "IAMUser"}
	console = timeline.Actor{SourceIdentity: sso.SourceIdentity, Type: "AssumedRole", AssertedIdentity: sso.AssertedIdentity,
		IssuerARN: sso.IssuerARN, OnBehalfOfUserID: sso.OnBehalfOfUserID, IdentityStoreARN: sso.IdentityStoreARN, ConsoleSignal: timeline.ConsoleSessionCredential}
	service = timeline.Actor{SourceIdentity: "autoscaling.amazonaws.com", Type: "AWSService"}
	root    = timeline.Actor{SourceIdentity: "arn:aws:iam::111111111111:root", Type: "Root"}
)

func mustRules(t testing.TB) *rules.Set {
	t.Helper()
	rs, err := rules.Default()
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func storeWith(t testing.TB, rows ...timeline.Row) *store.Memory {
	t.Helper()
	st := store.NewMemory()
	for i := range rows {
		if _, err := st.ReplaceEvent(context.Background(), rows[i].EventKey(), rows[i].NormalizerVersion, rows[i:i+1]); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func TestEngineAdapter(t *testing.T) {
	ctx := context.Background()
	eng := Engine{E: attrib.New(attrib.Options{})}
	if eng.Name() != EngineAttrib {
		t.Fatal("name")
	}
	cases := []struct {
		name     string
		actor    timeline.Actor
		kind     string
		conf     string
		clickops bool
		path     string
		reasons  []Reason
	}{
		{"identity center", sso, ActorPerson, ConfidenceHigh, false, PathAPI, nil},
		{"self-asserted", selfAsserted, ActorUnknown, ConfidenceNone, false, PathAPI, []Reason{ReasonUnattributed}},
		{"iam user", iamUser, ActorUnknown, ConfidenceNone, false, PathAPI, []Reason{ReasonUnattributed}},
		{"console", console, ActorPerson, ConfidenceHigh, true, PathConsole, []Reason{ReasonClickOps}},
		{"aws service", service, ActorAutomation, ConfidenceHigh, false, PathAWSService, nil},
		{"root", root, ActorRoot, ConfidenceHigh, false, PathAPI, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := row("e1", "arn:aws:s3:::example-bucket", "s3_bucket", t0, c.actor)
			a, err := eng.Attribute(ctx, &r)
			if err != nil {
				t.Fatal(err)
			}
			if a.ActorKind != c.kind || a.Confidence != c.conf || a.ClickOps != c.clickops || a.Path != c.path {
				t.Errorf("got %+v", a)
			}
			if a.ManagedInCode != Unknown || a.Engine != EngineAttrib || a.Rule == "" || a.Evidence == nil {
				t.Errorf("engine fields: %+v", a)
			}
			if got := ReasonsOf(&a, ConfidenceMedium); !slices.Equal(got, c.reasons) {
				t.Errorf("reasons %v, want %v", got, c.reasons)
			}
		})
	}
	if a := FromResult(&attrib.Result{ActorKind: attrib.KindUnknown}); a.Evidence == nil {
		t.Error("nil evidence must become empty")
	}
}

func TestReasonsOfThreshold(t *testing.T) {
	a := Attribution{ActorKind: ActorPerson, Confidence: ConfidenceMedium}
	if r := ReasonsOf(&a, ConfidenceMedium); len(r) != 0 {
		t.Errorf("medium at medium: %v", r)
	}
	if r := ReasonsOf(&a, ConfidenceHigh); !slices.Equal(r, []Reason{ReasonLowConfidence}) {
		t.Errorf("medium at high: %v", r)
	}
	a.Confidence = "bogus"
	if r := ReasonsOf(&a, ConfidenceLow); !slices.Equal(r, []Reason{ReasonUnattributed}) {
		t.Errorf("unknown confidence: %v", r)
	}
	for _, s := range []string{"clickops", "unattributed", "low-confidence", " low_confidence "} {
		if _, ok := ParseReason(s); !ok {
			t.Errorf("ParseReason(%q) failed", s)
		}
	}
	if _, ok := ParseReason("not_in_code"); ok {
		t.Error("not_in_code is a filter, not a reason")
	}
	if !ValidTri(Yes) || ValidTri("maybe") || !ValidConfidence(ConfidenceNone) || ValidConfidence("x") {
		t.Error("validators")
	}
}

// fake stands in for the attribution engine with its full result shape.
type fake map[string]Attribution

func (f fake) Attribute(_ context.Context, r *timeline.Row) (Attribution, error) {
	a, ok := f[r.SourceEventID]
	if !ok {
		return Attribution{}, errors.New("no attribution")
	}
	return a, nil
}

func fixtureIndex(t *testing.T) *Index {
	t.Helper()
	st := storeWith(t,
		row("e1", "arn:aws:s3:::alpha", "s3_bucket", t0, sso),
		row("e2", "arn:aws:s3:::alpha", "s3_bucket", t0.Add(time.Hour), iamUser),
		row("e3", "arn:aws:s3:::beta", "s3_bucket", t0.Add(2*time.Hour), console),
		row("e4", "arn:aws:iam::111111111111:role/deploy", "iam_role", t0.Add(-time.Hour), selfAsserted),
		row("e5", "arn:aws:lambda:us-east-1:111111111111:function:api", "lambda_function", t0.Add(30*time.Minute), timeline.Actor{}),
	)
	failed := row("e6", "arn:aws:s3:::alpha", "s3_bucket", t0.Add(3*time.Hour), iamUser)
	failed.Outcome = timeline.OutcomeFailure
	if _, err := st.ReplaceEvent(context.Background(), failed.EventKey(), failed.NormalizerVersion, []timeline.Row{failed}); err != nil {
		t.Fatal(err)
	}
	other := row("e9", "arn:aws:s3:::alpha", "s3_bucket", t0, iamUser)
	other.OrgID = "org-b"
	if _, err := st.ReplaceEvent(context.Background(), other.EventKey(), other.NormalizerVersion, []timeline.Row{other}); err != nil {
		t.Fatal(err)
	}
	f := fake{
		"e1": {ActorKind: ActorPerson, ActorID: "ana@example.com", Confidence: ConfidenceHigh, Path: PathAPI, Evidence: []string{"sso"}, ManagedInCode: No, PlannedInCode: No},
		"e2": {ActorKind: ActorUnknown, Confidence: ConfidenceNone, Evidence: []string{"iam user"}, UnattributedReason: "an IAM user with no owner tag", ManagedInCode: No, PlannedInCode: No},
		"e3": {ActorKind: ActorPerson, ActorID: "ana@example.com", Confidence: ConfidenceHigh, Path: PathConsole, ClickOps: true, ManagedInCode: Yes, PlannedInCode: No, CodeAddress: "aws_s3_bucket.beta"},
		"e4": {ActorKind: ActorRepo, ActorID: "example-org/infra", Ref: "refs/heads/main", Confidence: ConfidenceLow, ManagedInCode: Unknown},
		"e5": {ActorKind: ActorRoot, Confidence: ConfidenceNone, ManagedInCode: Unknown, Via: []string{"role/a"}},
	}
	ix, err := Build(context.Background(), st, mustRules(t), "org-a", f, ConfidenceMedium)
	if err != nil {
		t.Fatal(err)
	}
	return ix
}

func TestIndexQuery(t *testing.T) {
	ix := fixtureIndex(t)
	n := ix.Counts()
	if n.Changes != 5 || n.Unexplained != 4 || n.UnexplainedShare == nil || *n.UnexplainedShare != 0.8 {
		t.Fatalf("counts %+v", n)
	}
	page, err := ix.Query(Query{})
	if err != nil {
		t.Fatal(err)
	}
	var keys []string
	for _, g := range page.Groups {
		keys = append(keys, g.Subject)
	}
	// Newest group first: beta (t0+2h), alpha (t0+1h), function (t0+30m), role (t0-1h).
	want := []string{"arn:aws:s3:::beta", "arn:aws:s3:::alpha", "arn:aws:lambda:us-east-1:111111111111:function:api", "arn:aws:iam::111111111111:role/deploy"}
	if !slices.Equal(keys, want) || page.Matched != 4 || page.NextCursor != "" {
		t.Fatalf("groups %v matched %d cursor %q", keys, page.Matched, page.NextCursor)
	}
	if alpha := page.Groups[1]; alpha.Count != 1 || alpha.Changes[0].ID != "e2" {
		t.Errorf("alpha holds only the unexplained change: %+v", alpha)
	}
	beta := page.Groups[0].Changes[0]
	if beta.Path != PathConsole || !strings.Contains(beta.Text.Why[0], "managed in code") {
		t.Errorf("beta: %+v", beta.Text)
	}

	for _, c := range []struct {
		name string
		q    Query
		want int
	}{
		{"reason clickops", Query{Reasons: []Reason{ReasonClickOps}}, 1},
		{"reason unattributed", Query{Reasons: []Reason{ReasonUnattributed}}, 2},
		{"not in code", Query{ManagedInCode: No}, 1},
		{"account", Query{Account: "222222222222"}, 0},
		{"resource", Query{Resource: "arn:aws:s3:::beta"}, 1},
		{"from", Query{From: t0.Add(31 * time.Minute)}, 2},
		{"to", Query{To: t0.Add(30 * time.Minute)}, 1},
	} {
		p, err := ix.Query(c.q)
		if err != nil || p.Matched != c.want {
			t.Errorf("%s: matched %d, want %d (%v)", c.name, p.Matched, c.want, err)
		}
	}

	if ev := ix.Event("e3"); len(ev) != 1 || ev[0].Attribution.CodeAddress != "aws_s3_bucket.beta" {
		t.Errorf("event e3: %+v", ev)
	}
	if ev := ix.Event("e9"); len(ev) != 0 {
		t.Error("another org's event must not be found")
	}
}

func TestPagination(t *testing.T) {
	ix := fixtureIndex(t)
	var seen []string
	cursor := ""
	for range 10 {
		p, err := ix.Query(Query{Limit: 1, PerGroup: 1, Cursor: cursor})
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range p.Groups {
			seen = append(seen, g.EntityKey)
		}
		if p.NextCursor == "" {
			break
		}
		cursor = p.NextCursor
	}
	if len(seen) != 4 {
		t.Fatalf("paged through %v", seen)
	}
	if _, err := ix.Query(Query{Cursor: "%%%"}); !errors.Is(err, ErrBadCursor) {
		t.Errorf("bad cursor: %v", err)
	}
	if _, err := ix.Query(Query{Cursor: "e30"}); !errors.Is(err, ErrBadCursor) {
		t.Errorf("cursor without a key: %v", err)
	}
}

func TestPerGroupTruncates(t *testing.T) {
	var rows []timeline.Row
	for i := range 5 {
		rows = append(rows, row("e"+string(rune('a'+i)), "arn:aws:s3:::alpha", "s3_bucket", t0.Add(time.Duration(i)*time.Minute), iamUser))
	}
	unattr := fake{}
	for _, r := range rows {
		unattr[r.SourceEventID] = Attribution{ActorKind: ActorUnknown, Confidence: ConfidenceNone}
	}
	ix, err := Build(context.Background(), storeWith(t, rows...), mustRules(t), "org-a", unattr, ConfidenceMedium)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := ix.Query(Query{PerGroup: 2})
	g := p.Groups[0]
	if g.Count != 5 || len(g.Changes) != 2 || !g.Truncated || g.Changes[0].ID != "ee" {
		t.Errorf("group %+v", g)
	}
}

func TestBuildErrors(t *testing.T) {
	if _, err := Build(context.Background(), store.NewMemory(), nil, "o", fake{}, ConfidenceNone); err == nil {
		t.Error("min confidence none must be refused")
	}
	st := storeWith(t, row("e1", "arn:aws:s3:::alpha", "s3_bucket", t0, sso))
	if _, err := Build(context.Background(), st, nil, "org-a", fake{}, ConfidenceMedium); err == nil {
		t.Error("an attributor error must surface")
	}
	ix, err := Build(context.Background(), store.NewMemory(), nil, "org-a", fake{}, ConfidenceLow)
	if err != nil || ix.Counts().UnexplainedShare != nil {
		t.Errorf("empty index: %v %+v", err, ix.Counts())
	}
}

func TestDescribe(t *testing.T) {
	rs := mustRules(t)
	mk := func(a Attribution, actor timeline.Actor) Change {
		r := row("e1", "arn:aws:ssm:us-east-1:111111111111:parameter/app/url", "ssm_parameter", t0, actor)
		r.Action = "create"
		return newChange(&r, &a, ConfidenceMedium, rs)
	}
	cases := []struct {
		a     Attribution
		actor timeline.Actor
		want  []string
	}{
		{Attribution{ActorKind: ActorPerson, ActorID: "ana@example.com", Confidence: ConfidenceHigh, Via: []string{"role/hop"}}, sso,
			[]string{"On 2026-10-30 12:00:00 UTC, ana@example.com (high confidence, acting as role AWSReservedSSO_Admin_0a1b through role/hop) created SSM Parameter Store parameter app/url (bucketPolicy) with the PutBucketPolicy call, through the AWS API (a CLI, SDK or script)."}},
		{Attribution{ActorKind: ActorPerson, ActorID: "bo@example.com", Confidence: ConfidenceLow}, selfAsserted,
			[]string{"a session of role ops that the caller named bo@example.com (low confidence it was them)", "The link to a person is weak"}},
		{Attribution{ActorKind: ActorPerson, ActorID: "cy@example.com", Confidence: ConfidenceLow}, iamUser,
			[]string{"IAM user deploy (possibly cy@example.com, low confidence)"}},
		{Attribution{ActorKind: ActorRepo, ActorID: "example-org/infra", Ref: "main", Confidence: ConfidenceHigh, Path: PathCI}, selfAsserted,
			[]string{"the repository example-org/infra@main (high confidence, acting as a session of role ops named bo@example.com)", "from a CI pipeline"}},
		{Attribution{ActorKind: ActorAutomation, ActorID: "autoscaling.amazonaws.com", Confidence: ConfidenceHigh}, service,
			[]string{"the AWS service autoscaling.amazonaws.com", "by an AWS service acting for the account"}},
		{Attribution{ActorKind: ActorAutomation, ActorID: "ecs-tasks.amazonaws.com", Confidence: ConfidenceLow}, service,
			[]string{"The link to the caller is weak (low confidence)"}},
		{Attribution{ActorKind: ActorAutomation, ActorID: "lambda.amazonaws.com", Confidence: ConfidenceMedium, Via: []string{"arn:aws:iam::111111111111:role/orders-fn-exec"}}, service,
			[]string{"the AWS service lambda.amazonaws.com (acting as role orders-fn-exec) created"}},
		{Attribution{ActorKind: ActorRoot, Confidence: ConfidenceNone}, root, []string{"the root user of account 111111111111 (shared"}},
		{Attribution{ActorKind: ActorUnknown, Confidence: ConfidenceNone, Path: PathAWSService, InvokedBy: "cloudformation.amazonaws.com",
			UnattributedReason: attrib.ReasonSelfAssertedSession}, selfAsserted,
			[]string{"a session of role ops named bo@example.com created", "through CloudFormation (cloudformation.amazonaws.com), which made the call with that identity's credentials"}},
		{Attribution{ActorKind: ActorUnknown, Confidence: ConfidenceNone, UnattributedReason: "a reason the page has no words for"}, root,
			[]string{"On 2026-10-30 12:00:00 UTC, the root user of account 111111111111 created", "Nobody linked: a reason the page has no words for."}},
		{Attribution{ActorKind: ActorUnknown, Confidence: ConfidenceNone, UnattributedReason: attrib.ReasonIAMUserNoOwner}, iamUser,
			[]string{"UTC, IAM user deploy created", "Nobody linked: it is an IAM user with no owner tag naming a person."}},
		{Attribution{ActorKind: ActorUnknown, Confidence: ConfidenceNone, ClickOps: true}, timeline.Actor{SourceIdentity: "AIDAEXAMPLE"},
			[]string{"identity AIDAEXAMPLE created", "by hand in the AWS console", "Made by hand in the AWS console, not through code.", "Nobody linked: the record does not prove which person or repository acted."}},
		{Attribution{ActorKind: ActorUnknown}, timeline.Actor{Type: "AWSService"}, []string{"UTC, an AWS service created"}},
		{Attribution{ActorKind: ActorUnknown}, timeline.Actor{}, []string{"an unnamed identity"}},
		{Attribution{ActorKind: ActorUnknown, UnattributedReason: attrib.ReasonServiceForAccount}, timeline.Actor{Type: "AWSAccount", SourceIdentity: "cloudformation.amazonaws.com",
			InvokedBy: "cloudformation.amazonaws.com", AccountID: "222222222222"},
			[]string{"the AWS service cloudformation.amazonaws.com acting for account 222222222222 created", "an AWS service made the call for an account"}},
		{Attribution{ActorKind: ActorUnknown, UnattributedReason: attrib.ReasonCrossAccount}, timeline.Actor{Type: "AWSAccount", SourceIdentity: "AIDAEXAMPLE", AccountID: "222222222222"},
			[]string{"another AWS account (222222222222) created", "another AWS account, whose records are not read here"}},
		{Attribution{ActorKind: ActorUnknown, UnattributedReason: attrib.ReasonCrossAccount}, timeline.Actor{Type: "AWSAccount", SourceIdentity: "AIDAEXAMPLE"},
			[]string{"another AWS account (an account the record does not name) created"}},
	}
	for i, c := range cases {
		ch := mk(c.a, c.actor)
		all := ch.Text.Sentence + " | " + strings.Join(ch.Text.Why, " ")
		for _, w := range c.want {
			if !strings.Contains(all, w) {
				t.Errorf("case %d: %q lacks %q", i, all, w)
			}
		}
	}
	for _, c := range []struct{ in, want string }{
		{"arn:aws:s3:::bucket", "bucket"}, {"arn:aws:iam::1:role/a/b", "a/b"}, {"arn:aws:lambda:r:1:function:f", "f"},
		{"not-an-arn", "not-an-arn"}, {"arn:short", "arn:short"}, {"arn:aws:iam::1:root", "root"},
	} {
		if got := shortName(c.in); got != c.want {
			t.Errorf("shortName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	if accountOf("x") != "" || resourceName("unknown_type", "x", rs) != "unknown_type x" || roleName("arn:aws:iam::1:role/a/b/c") != "c" {
		t.Error("helpers")
	}
	if whyText("other", &Change{}) != "other" || pathText("") != pathText(PathAPI) {
		t.Error("fallbacks")
	}
	r := row("e1", "arn:aws:s3:::b", "s3_bucket", t0, iamUser)
	r.Action = "unheard_of"
	if c := newChange(&r, &Attribution{ActorKind: ActorUnknown}, ConfidenceMedium, nil); !strings.Contains(c.Text.What, "changed s3_bucket b") {
		t.Errorf("unknown action: %q", c.Text.What)
	}
}

func TestAgo(t *testing.T) {
	for _, c := range []struct {
		d    time.Duration
		want string
	}{
		{-time.Minute, "in the future"}, {10 * time.Second, "just now"}, {time.Minute, "1 minute ago"},
		{5 * time.Minute, "5 minutes ago"}, {3 * time.Hour, "3 hours ago"}, {72 * time.Hour, "3 days ago"},
	} {
		if got := Ago(t0.Add(c.d), t0); got != c.want {
			t.Errorf("Ago(%v) = %q, want %q", c.d, got, c.want)
		}
	}
}

func TestProgress(t *testing.T) {
	end := t0
	day := 24 * time.Hour
	stream := func(region, class string) timeline.Stream {
		return timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: acct, Region: region, EventClass: class}
	}
	ivs := []timeline.Interval{
		{Stream: stream("eu-west-1", "management"), From: end.Add(-10 * day), To: end, Status: timeline.CoverageBackfilled},
		{Stream: stream("eu-west-1", "management"), From: end.Add(-15 * day), To: end.Add(-9 * day), Status: timeline.CoverageBackfilled},
		{Stream: stream("eu-west-1", "management"), From: end.Add(-200 * day), To: end.Add(-150 * day), Status: timeline.CoverageBackfilled},
		{Stream: stream("eu-west-1", "data"), From: end.Add(-30 * day), To: end, Status: timeline.CoverageBackfilled},
		{Stream: stream("ap-south-1", "management"), From: end.Add(-3 * day), To: end, Status: timeline.CoverageFailed},
		{Stream: stream("us-west-2", "management"), From: end.Add(-30 * day), To: end.Add(time.Hour), Status: timeline.CoverageBackfilled},
	}
	b := Progress(ivs, end, 30)
	var got []string
	for _, r := range b.Regions {
		got = append(got, r.Region)
	}
	if !slices.Equal(got, []string{"ap-south-1", "eu-west-1", GlobalRegion, "us-west-2"}) {
		t.Fatalf("regions %v", got)
	}
	share := func(region string) RegionProgress {
		for _, r := range b.Regions {
			if r.Region == region {
				return r
			}
		}
		t.Fatalf("no %s", region)
		return RegionProgress{}
	}
	if s := share("eu-west-1").ReadShare; s != 0.5 {
		t.Errorf("eu-west-1 read %v, want 0.5 (15 of 30 days)", s)
	}
	if r := share("ap-south-1"); r.ReadShare != 0 || r.FailedShare != 0.1 || r.ReadFrom != nil {
		t.Errorf("ap-south-1 %+v", r)
	}
	if share("us-west-2").ReadShare != 1 || share(GlobalRegion).ReadShare != 0 || b.Complete {
		t.Errorf("progress %+v", b)
	}
	if b.ReadShare != (0+0.5+0+1)/4.0 {
		t.Errorf("mean %v", b.ReadShare)
	}
	if e := Progress(nil, end, 90); e.Complete || e.ReadShare != 0 || len(e.Regions) != 0 {
		t.Errorf("empty %+v", e)
	}
	full := Progress([]timeline.Interval{
		{Stream: stream(GlobalRegion, "management"), From: end.Add(-2 * day), To: end, Status: timeline.CoverageBackfilled},
	}, end, 1)
	if !full.Complete {
		t.Errorf("full %+v", full)
	}
	// The union of every region's reads: us-west-2 read the whole 30 days.
	if !b.ReadFrom.Equal(end.Add(-30*day)) || !b.ReadTo.Equal(end) || b.ReadSeconds != int64(30*day/time.Second) {
		t.Errorf("read span %v to %v, %d s", b.ReadFrom, b.ReadTo, b.ReadSeconds)
	}
	// Six hours read in full, in two regions with a gap between their reads,
	// against a 90-day window: the share rounds to 0%, the hours do not.
	six := Progress([]timeline.Interval{
		{Stream: stream(GlobalRegion, "management"), From: end.Add(-6 * time.Hour), To: end.Add(-4 * time.Hour), Status: timeline.CoverageBackfilled},
		{Stream: stream("eu-west-1", "management"), From: end.Add(-3 * time.Hour), To: end, Status: timeline.CoverageBackfilled},
	}, end, 90)
	if six.ReadSeconds != int64(5*time.Hour/time.Second) || !six.ReadFrom.Equal(end.Add(-6*time.Hour)) || !six.ReadTo.Equal(end) {
		t.Errorf("six hours %v to %v, %d s", six.ReadFrom, six.ReadTo, six.ReadSeconds)
	}
	if e := Progress(nil, end, 90); !e.ReadFrom.IsZero() || e.ReadSeconds != 0 {
		t.Errorf("empty read span %+v", e)
	}
}

// A change with no detailed rule says so, and names the call when the
// record named no resource.
func TestDescribeNoRule(t *testing.T) {
	rs := mustRules(t)
	a := Attribution{ActorKind: ActorRoot, Confidence: ConfidenceNone}
	r := row("e1", "arn:aws:iam::111111111111:role/app", rules.NoRuleEntityType, t0, root)
	r.SourceAction = "TagRole"
	c := newChange(&r, &a, ConfidenceMedium, rs)
	if s := c.Text.Sentence; !strings.Contains(s, "changed iam role/app with the TagRole call (SimpleChange has no detailed rule for it, so what changed is not known)") {
		t.Errorf("resource: %s", s)
	}
	r = row("e2", "arn:aws:simplechange:us-east-1:111111111111:no-rule/backup.amazonaws.com/UpdateBackupPlan", rules.NoRuleEntityType, t0, root)
	r.SourceAction = "UpdateBackupPlan"
	c = newChange(&r, &a, ConfidenceMedium, rs)
	if s := c.Text.Sentence; !strings.Contains(s, "made the UpdateBackupPlan call, which names no resource") || c.Text.Resource != "the UpdateBackupPlan call" {
		t.Errorf("no resource: %+v", c.Text)
	}
}
