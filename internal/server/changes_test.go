package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// identityStore holds two unattributed changes by two sessions of one role
// (session names are self-asserted, so attribution links nobody) to two
// resources, and one change by the same role name in another account.
func identityStore(t *testing.T) *store.Memory {
	t.Helper()
	st := store.NewMemory()
	at := time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	add := func(id, subject, tenant string, a timeline.Actor, n int) {
		r := timeline.Row{OrgID: "org-a", Subject: subject, EntityKey: "aws:" + subject, EntityType: "s3_bucket",
			Source: timeline.SourceCloudTrail, SourceTenant: tenant, SourceRegion: "us-east-1", SourceEventID: id,
			EventClass: "management", OccurredAt: at.Add(time.Duration(n) * time.Minute), Outcome: timeline.OutcomeSuccess,
			Action: "update", SourceAction: "PutBucketPolicy", Changed: []timeline.Changed{{Path: "bucketPolicy"}}, Actor: a,
			NormalizerVersion: "aws.cloudtrail/v1"}
		if _, err := st.ReplaceEvent(context.Background(), r.EventKey(), r.NormalizerVersion, []timeline.Row{r}); err != nil {
			t.Fatal(err)
		}
	}
	s1 := timeline.Actor{SourceIdentity: "arn:aws:sts::111111111111:assumed-role/deploy/run-1", Type: "AssumedRole",
		AssertedIdentity: "run-1", IssuerARN: "arn:aws:iam::111111111111:role/pipelines/deploy"}
	s2 := timeline.Actor{SourceIdentity: "arn:aws:sts::111111111111:assumed-role/deploy/run-2", Type: "AssumedRole", AssertedIdentity: "run-2"}
	add("c1", "arn:aws:s3:::example-bucket", "111111111111", s1, 0)
	add("c2", "arn:aws:s3:::example-logs", "111111111111", s2, 1)
	add("c3", "arn:aws:s3:::example-bucket", "222222222222",
		timeline.Actor{SourceIdentity: "arn:aws:sts::222222222222:assumed-role/deploy/run-1", Type: "AssumedRole", AssertedIdentity: "run-1"}, 2)
	add("c4", "arn:aws:s3:::example-bucket", "111111111111",
		timeline.Actor{Type: "AWSAccount", SourceIdentity: "cloudformation.amazonaws.com", AccountID: "222222222222",
			InvokedBy: "cloudformation.amazonaws.com"}, 3)
	return st
}

func TestChangesAPI(t *testing.T) {
	s := newServer(t, identityStore(t), nil)
	role := "arn:aws:iam::111111111111:role/deploy"
	r := get(t, s, tokenA, "/sec/change/changes?identity="+url.QueryEscape(role))
	if r.code != http.StatusOK {
		t.Fatalf("status %d: %s", r.code, r.body)
	}
	conforms(t, r, "ChangesPage")
	p := decode[ChangesResponse](t, r)
	if p.Org != "org-a" || p.Matched != 2 || len(p.Changes) != 2 || p.Changes[0].ID != "c2" || p.Changes[1].ID != "c1" ||
		p.Filters.Identity != role || p.Filters.Limit != 100 {
		t.Fatalf("role page %+v", p)
	}
	for _, c := range p.Changes {
		if c.Attribution.ActorKind != "unknown" || c.Actor.Identity != "aws:"+role || c.Actor.RoleARN == "" || c.ResourceARN == "" {
			t.Errorf("change %s: %+v %+v", c.ID, c.Actor, c.Attribution)
		}
	}
	if p.Changes[1].Actor.RoleARN != "arn:aws:iam::111111111111:role/pipelines/deploy" || p.Changes[0].Actor.RolePathUnknown != true {
		t.Errorf("role ARNs %q / unknown %v", p.Changes[1].Actor.RoleARN, p.Changes[0].Actor.RolePathUnknown)
	}

	// By resource, across callers and accounts; filtered and paged.
	p = decode[ChangesResponse](t, get(t, s, tokenA, "/sec/change/changes?resource="+url.QueryEscape("arn:aws:s3:::example-bucket")))
	if p.Matched != 3 {
		t.Fatalf("bucket matched %d", p.Matched)
	}
	if c := p.Changes[0]; c.ID != "c4" || c.Actor.IdentityKind != "aws_account" || c.Actor.Identity != "aws-account:aws:222222222222" || c.Actor.CallerARN != "" {
		t.Errorf("AWSAccount caller %+v", c.Actor)
	}
	r = get(t, s, tokenA, "/sec/change/changes?resource=arn:aws:s3:::example-bucket&account=111111111111&from=2026-10-30&to=2026-10-30&limit=1")
	conforms(t, r, "ChangesPage")
	p = decode[ChangesResponse](t, r)
	if p.Matched != 2 || len(p.Changes) != 1 || p.NextCursor == "" || p.Filters.From == nil || p.Filters.To == nil || p.Filters.Account != "111111111111" {
		t.Fatalf("filtered page %+v", p)
	}
	p = decode[ChangesResponse](t, get(t, s, tokenA, "/sec/change/changes?resource=arn:aws:s3:::example-bucket&account=111111111111&limit=1&cursor="+p.NextCursor))
	if len(p.Changes) != 1 || p.Changes[0].ID != "c1" || p.NextCursor != "" {
		t.Fatalf("second page %+v", p)
	}

	for _, bad := range []string{"limit=0", "limit=501", "limit=x", "from=yesterday", "to=nope", "cursor=%21%21"} {
		r := get(t, s, tokenA, "/sec/change/changes?"+bad)
		if r.code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, r.code)
		}
		conforms(t, r, "Error")
	}
	if r := get(t, s, "", "/sec/change/changes"); r.code != http.StatusUnauthorized {
		t.Errorf("no token: %d", r.code)
	}
	if r := get(t, s, tokenA, "/sec/change/changes?org=org-b"); r.code != http.StatusNotFound {
		t.Errorf("other org: %d", r.code)
	}
	if p := decode[ChangesResponse](t, get(t, s, tokenB, "/sec/change/changes?identity="+url.QueryEscape(role))); p.Matched != 0 || p.Changes == nil {
		t.Errorf("org-b sees %+v", p)
	}
}

// A resource name with query delimiters is percent-encoded in its link, and
// the link selects exactly that resource.
func TestChangesLinkEscapesQueryDelimiters(t *testing.T) {
	st := store.NewMemory()
	subject := "arn:aws:ssm:us-east-1:111111111111:parameter/a&identity=b#c d+e"
	r := timeline.Row{OrgID: "org-a", Subject: subject, EntityKey: "aws:" + subject, EntityType: "ssm_parameter",
		Source: timeline.SourceCloudTrail, SourceTenant: "111111111111", SourceRegion: "us-east-1", SourceEventID: "x1",
		EventClass: "management", OccurredAt: time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC), Outcome: timeline.OutcomeSuccess,
		Action: "update", SourceAction: "PutParameter", Changed: []timeline.Changed{{Path: "value"}},
		Actor: timeline.Actor{SourceIdentity: "arn:aws:iam::111111111111:user/carol", Type: "IAMUser"}, NormalizerVersion: "aws.cloudtrail/v1"}
	if _, err := st.ReplaceEvent(context.Background(), r.EventKey(), r.NormalizerVersion, []timeline.Row{r}); err != nil {
		t.Fatal(err)
	}
	s := newServer(t, st, func(o *Options) { o.Auth = SingleOrg("org-a") })
	html := string(get(t, s, "", "/classic/changes").body)
	const link = `href="/classic/changes?resource=aws%3aarn%3aaws%3assm%3aus-east-1%3a111111111111%3aparameter%2fa%26identity%3db%23c%20d%2be"`
	if !strings.Contains(html, link) {
		t.Fatalf("link not percent-encoded; page:\n%s", html)
	}
	target := strings.TrimSuffix(strings.TrimPrefix(link, `href="`), `"`)
	p := decode[ChangesResponse](t, get(t, s, "", "/sec/change"+strings.TrimPrefix(target, "/classic")))
	if p.Matched != 1 || p.Filters.Identity != "" || p.Filters.Resource != "aws:"+subject {
		t.Fatalf("following the link: %+v", p.Filters)
	}
}

func TestChangesPage(t *testing.T) {
	s := newServer(t, identityStore(t), func(o *Options) { o.Auth = SingleOrg("org-a") })
	role := "arn:aws:iam::111111111111:role/deploy"
	r := get(t, s, "", "/classic/changes?identity="+url.QueryEscape(role))
	if r.code != http.StatusOK || !strings.HasPrefix(r.hdr.Get("Content-Type"), "text/html") {
		t.Fatalf("page %d %s", r.code, r.hdr.Get("Content-Type"))
	}
	html := string(r.body)
	for _, want := range []string{
		"Changes by " + role, "2 changes",
		// The ARNs the record states, linked to their activity and timeline.
		`<a href="/classic/changes?identity=arn%3aaws%3asts%3a%3a111111111111%3aassumed-role%2fdeploy%2frun-1"><code class="arn">arn:aws:sts::111111111111:assumed-role/deploy/run-1</code></a>`,
		`<code class="arn">arn:aws:iam::111111111111:role/pipelines/deploy</code></a>: every session of this role`,
		"(its path is not in the record)",
		`<a href="/classic/changes?resource=aws%3aarn%3aaws%3as3%3a%3a%3aexample-bucket"><code class="arn">arn:aws:s3:::example-bucket</code></a>`,
		"Attribution: who we think started it",
		"a session of an IAM role",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	if strings.Contains(html, "style=") || strings.Contains(html, "<script") {
		t.Error("the page must need no inline style or script (CSP)")
	}
	// The ARNs come before the attribution in each change.
	if i, j := strings.Index(html, `<dl class="ids">`), strings.Index(html, "Attribution: who we think"); i < 0 || j < i {
		t.Error("ARNs must come before attribution")
	}

	r = get(t, s, "", "/classic/changes?resource=arn:aws:s3:::example-bucket&limit=1&from=2026-10-30&to=2026-10-30")
	html = string(r.body)
	for _, want := range []string{"Changes to arn:aws:s3:::example-bucket", "Older changes", "cursor=", `value="2026-10-30"`,
		"account <code>222222222222</code>", "an AWS account, whose own CloudTrail shows who acted",
		"<code>cloudformation.amazonaws.com</code>, the AWS service that made the call"} {
		if !strings.Contains(html, want) {
			t.Errorf("resource page lacks %q", want)
		}
	}
	if html := string(get(t, s, "", "/classic/changes?identity="+url.QueryEscape(role)+"&resource=arn:aws:s3:::example-logs").body); !strings.Contains(html, "Changes by "+role+" to arn:aws:s3:::example-logs") {
		t.Error("identity and resource title")
	}
	if html := string(get(t, s, "", "/classic/changes").body); !strings.Contains(html, "All changes") || !strings.Contains(html, "4 changes") {
		t.Error("all changes page")
	}
	if html := string(get(t, s, "", "/classic/changes?identity=nobody").body); !strings.Contains(html, "No changes match") {
		t.Error("empty page")
	}
	if r := get(t, s, "", "/classic/changes?limit=0"); r.code != http.StatusBadRequest || !strings.Contains(string(r.body), "limit") {
		t.Errorf("bad request: %d %s", r.code, r.body)
	}

	// The unexplained page shows the same ARNs first and links to them.
	html = string(get(t, s, "", "/classic/unexplained").body)
	for _, want := range []string{`<dl class="ids">`, "every change to this resource", `href="/classic/changes?identity=`, "Attribution: who we think started it"} {
		if !strings.Contains(html, want) {
			t.Errorf("unexplained page lacks %q", want)
		}
	}
}
