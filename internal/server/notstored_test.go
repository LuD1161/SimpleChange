package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/ingest"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// rec is a synthetic management write in account 111111111111.
func rec(id, source, name, extra string) string {
	if extra != "" {
		extra = "," + extra
	}
	return fmt.Sprintf(`{"eventVersion":"1.10","eventID":%q,"eventTime":"2026-10-26T10:00:%02dZ","awsRegion":"us-east-1","recipientAccountId":"111111111111",`+
		`"eventSource":%q,"eventName":%q,"readOnly":false,"eventType":"AwsApiCall","eventCategory":"Management",`+
		`"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/u"}%s}`, id, len(id), source, name, extra)
}

// docs/adr/0012: beside the headline, the API and page show the writes that
// made no change, why, and the most frequent calls; how many changes have
// no detailed rule; and what is never counted.
func TestNotStoredShown(t *testing.T) {
	rs := mustRules(t)
	st := loadFixtures(t, rs)
	lines := []string{
		rec("f1", "ec2.amazonaws.com", "AttachVerifiedAccessTrustProvider", `"errorCode":"AccessDenied"`),
		rec("f22", "ec2.amazonaws.com", "AttachVerifiedAccessTrustProvider", `"errorCode":"AccessDenied"`),
		strings.Replace(rec("n333", "example.amazonaws.com", "SetThing", ""), `"readOnly":false,`, "", 1),
		rec("k4444", "example.amazonaws.com", "SetThing", ""),
		rec("i55555", "ssm.amazonaws.com", "PutInventory", ""),
	}
	r := ingest.New(ingest.Options{Store: st, Now: func() time.Time { return now },
		Normalizer: &normalize.Normalizer{Rules: rs, Org: "org-a", Mode: timeline.ModeBackfill}})
	if err := r.Stream(context.Background(), strings.NewReader(strings.Join(lines, "\n")), "test", false, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Finish(context.Background()); err != nil {
		t.Fatal(err)
	}
	s := newServer(t, st, nil)
	resp := get(t, s, tokenA, "/sec/change/unexplained?account=222222222222")
	conforms(t, resp, "UnexplainedPage")
	p := decode[UnexplainedResponse](t, resp).Progress
	ns := p.NotStored
	if ns.Records != 3 || ns.Reasons[normalize.DropFailed] != 2 || ns.Reasons[normalize.DropReadOnlyUnknown] != 1 || ns.CallNames != 2 ||
		ns.TopCalls[0] != (store.DroppedCall{EventSource: "ec2.amazonaws.com", EventName: "AttachVerifiedAccessTrustProvider", Count: 2}) ||
		ns.Since == nil || ns.Until == nil || len(ns.IgnoredCalls) != len(rs.Ignored) {
		t.Errorf("not stored %+v (filters do not apply to it)", ns)
	}
	if p.Counts.NoRule != 1 || p.Counts.NoRuleUnexplained != 1 {
		t.Errorf("counts %+v", p.Counts)
	}
	pr := get(t, s, tokenA, "/sec/change/progress")
	conforms(t, pr, "ProgressResponse")
	if got := decode[ProgressResponse](t, pr).NotStored.Records; got != 3 {
		t.Errorf("progress not_stored.records %d", got)
	}
	// org-b has none, and says so.
	if got := decode[ProgressResponse](t, get(t, s, tokenB, "/sec/change/progress")).NotStored; got.Records != 0 || got.TopCalls == nil || got.Reasons == nil {
		t.Errorf("org-b %+v", got)
	}

	page := newServer(t, st, func(o *Options) { o.Auth = SingleOrg("org-a") })
	html := string(get(t, page, "", "/classic/unexplained").body)
	for _, want := range []string{
		"Not in this count: 3 records read from CloudTrail that may be writes but recorded no change",
		"2 failed, so they changed nothing",
		"1 have no rule and a record that does not say whether the call was a write",
		"<code>ec2.amazonaws.com AttachVerifiedAccessTrustProvider</code>: 2",
		"1 of those changes (1 unexplained) are calls SimpleChange has no detailed rule for",
		"the filters below do not change them", "data events", "<code>ssm.amazonaws.com PutInventory</code>",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	html = string(get(t, newServer(t, st, func(o *Options) { o.Auth = SingleOrg("org-b") }), "", "/classic/unexplained").body)
	if !strings.Contains(html, "No record read from CloudTrail was left out of this count") || strings.Contains(html, "no detailed rule for") {
		t.Error("org-b page")
	}
	so := s.OrgSummaries()["org-a"]
	if so.NotStored != 3 || so.NoRule != 1 {
		t.Errorf("serve telemetry %+v", so)
	}
}

// A reason the page has no words for (a newer rule set's) is still shown.
func TestNotStoredUnknownReason(t *testing.T) {
	st := store.NewMemory()
	k := timeline.EventKey{Org: "org-a", Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: "x"}
	if _, err := st.ReplaceEvents(context.Background(), []store.EventBatch{{Key: k,
		Dropped: &store.Dropped{EventSource: "a.amazonaws.com", EventName: "B", Reason: "future_reason", OccurredAt: now}}}); err != nil {
		t.Fatal(err)
	}
	html := string(get(t, newServer(t, st, func(o *Options) { o.Auth = SingleOrg("org-a") }), "", "/classic/unexplained").body)
	if !strings.Contains(html, "1 made no change (future_reason)") {
		t.Error("unlabelled reason not shown")
	}
}

type droppedFails struct{ store.Store }

func (droppedFails) DroppedWrites(context.Context, string, int) (store.DroppedSummary, error) {
	return store.DroppedSummary{}, errors.New("dropped writes unavailable")
}

func TestNotStoredError(t *testing.T) {
	s := newServer(t, droppedFails{store.NewMemory()}, nil)
	if r := get(t, s, tokenA, "/sec/change/progress"); r.code != http.StatusInternalServerError {
		t.Errorf("status %d", r.code)
	}
}
