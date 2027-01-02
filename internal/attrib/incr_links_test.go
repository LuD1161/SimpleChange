package attrib

import (
	"context"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Day 2 brings a new session with the same session ARN as day 1 (a role
// session name reused across days). The old answer joined by ARN must not
// be recomputed: the new session was issued after the old call.
func TestRepeatedSessionARNDoesNotReopenOldAnswer(t *testing.T) {
	d := answerDB(t)
	s1 := timeline.Session{Tenant: "111111111111", EventID: "s1", Kind: timeline.SessionAssumeRole,
		AccessKeyID: "ASIAEXAMPLEKEY000001", RoleARN: "arn:aws:iam::111111111111:role/deploy",
		SessionName: "stable", SessionARN: "arn:aws:sts::111111111111:assumed-role/deploy/stable",
		IssuedAt: t0, Expires: t0.Add(time.Hour),
		Caller: timeline.Actor{Type: "IAMUser", SourceIdentity: carol, AccessKeyID: "AKIAEXAMPLECAROL0001"}}
	// e1 is by a call whose access key has no session: it joins the session
	// with its exact ARN (s1), so its answer records the A link.
	e1 := callRow("e1", 300, timeline.Actor{Type: "AssumedRole", SourceIdentity: s1.SessionARN,
		IssuerARN: s1.RoleARN, AccessKeyID: "ASIAEXAMPLEOTHER0001", AssertedIdentity: "stable"})
	store1(t, d, []timeline.Row{e1}, s1)
	mustUpdate(t, d, UpdateOptions{}, ModeFill)

	var aLinks int
	if err := d.AnswersByLink(ctx, "o", store.Link{Kind: store.LinkSessionARN, Value: s1.SessionARN}, time.Time{}, func(timeline.EventKey) error {
		aLinks++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if aLinks != 1 {
		t.Fatalf("day-1 answer recorded %d A links, want 1", aLinks)
	}

	// Day 2: a new session with the same ARN, issued two hours after e1,
	// and a call signed by it.
	s2 := s1
	s2.EventID, s2.AccessKeyID = "s2", "ASIAEXAMPLEKEY000002"
	s2.IssuedAt, s2.Expires = t0.Add(2*time.Hour), t0.Add(3*time.Hour)
	e2 := callRow("e2", 300+120*60, timeline.Actor{Type: "AssumedRole", SourceIdentity: s1.SessionARN,
		IssuerARN: s1.RoleARN, AccessKeyID: s2.AccessKeyID, AssertedIdentity: "stable"})
	store1(t, d, []timeline.Row{e2}, s2)
	res := mustUpdate(t, d, UpdateOptions{StoredConfig: true, NoFill: true}, ModeIncremental)
	if res.Reopened[string(store.LinkSessionARN)] != 0 {
		t.Errorf("reopened %d answers through a later session with the same ARN: %+v", res.Reopened[string(store.LinkSessionARN)], res.Reopened)
	}
	_ = res
	same(t, d, Config{}, nil)
}

// Two changed sessions with the same session ARN, inserted later-issued
// first and earlier-issued second: the earlier one must still reopen the
// stored answer that recorded the ARN, exactly as one query with the
// earliest issue time does.
func TestDuplicateSessionARNEarlierIssuedLater(t *testing.T) {
	d := answerDB(t)
	arn := "arn:aws:sts::111111111111:assumed-role/deploy/stable"
	s1 := timeline.Session{Tenant: "111111111111", EventID: "s1", Kind: timeline.SessionAssumeRole,
		AccessKeyID: "ASIAEXAMPLEKEY000001", RoleARN: "arn:aws:iam::111111111111:role/deploy",
		SessionName: "stable", SessionARN: arn, IssuedAt: t0, Expires: t0.Add(time.Hour),
		Caller: timeline.Actor{Type: "IAMUser", SourceIdentity: carol, AccessKeyID: "AKIAEXAMPLECAROL0001"}}
	e1 := callRow("e1", 300, timeline.Actor{Type: "AssumedRole", SourceIdentity: arn,
		IssuerARN: s1.RoleARN, AccessKeyID: "ASIAEXAMPLEOTHER0001", AssertedIdentity: "stable"})
	store1(t, d, []timeline.Row{e1}, s1)
	mustUpdate(t, d, UpdateOptions{}, ModeFill)

	later := s1
	later.EventID, later.AccessKeyID = "s-late", "ASIAEXAMPLEKEY000002"
	later.IssuedAt, later.Expires = t0.Add(2*time.Hour), t0.Add(3*time.Hour)
	earlier := s1
	earlier.EventID, earlier.AccessKeyID = "s-earlier", "ASIAEXAMPLEKEY000003"
	earlier.IssuedAt, earlier.Expires = t0.Add(time.Minute), t0.Add(2*time.Hour)
	store1(t, d, nil, later)
	store1(t, d, nil, earlier)
	res := mustUpdate(t, d, UpdateOptions{StoredConfig: true, NoFill: true}, ModeIncremental)
	if res.Reopened[string(store.LinkSessionARN)] != 1 {
		t.Errorf("reopened %d answers through the earlier duplicate ARN, want 1: %+v", res.Reopened[string(store.LinkSessionARN)], res)
	}
	same(t, d, Config{}, nil)
}

// A row on an IAM user that changes nothing the owner reader looks at (not
// a tag change, not a delete) must not reopen answers linked to that user.
func TestUnrelatedUserRowDoesNotReopen(t *testing.T) {
	d := answerDB(t)
	store1(t, d, []timeline.Row{carolCall("e1", 1)})
	mustUpdate(t, d, UpdateOptions{}, ModeFill)
	// e1 recorded the U link for carol.
	if err := d.AnswersByLink(ctx, "o", store.Link{Kind: store.LinkIAMUser, Value: nameOnlyIAM(carol)}, time.Time{}, func(timeline.EventKey) error {
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	store1(t, d, []timeline.Row{userRow("t1", "carol", "update", "", 9)})
	res := mustUpdate(t, d, UpdateOptions{StoredConfig: true, NoFill: true}, ModeIncremental)
	if res.Reopened[string(store.LinkIAMUser)] != 0 {
		t.Errorf("reopened %d answers on an unrelated IAM user row: %+v", res.Reopened[string(store.LinkIAMUser)], res.Reopened)
	}
	same(t, d, Config{}, nil)
}

// A new Identity Center sign-in session the next day uses the same
// deterministic sso-sign-in key. It must not reopen day-1 answers; a late
// sign-in record with the same time as the day-1 session still must.
func TestSSOSignInKeyIsTimeScoped(t *testing.T) {
	d := answerDB(t)
	created := t0
	sso := ssoActor(created, "")
	e1 := callRow("e1", 60, sso) // one minute after the session was created
	si1 := signInFact("f1", timeline.SessionSSOFederate, created.Add(-time.Second))
	store1(t, d, []timeline.Row{e1}, si1)
	mustUpdate(t, d, UpdateOptions{}, ModeFill)

	link := store.Link{Kind: store.LinkAccessKey, Value: timeline.SSOSignInKey("111111111111", "ExampleProbe", ssoUser)}
	var kLinks int
	if err := d.AnswersByLink(ctx, "o", link, time.Time{}, func(timeline.EventKey) error { kLinks++; return nil }); err != nil {
		t.Fatal(err)
	}
	if kLinks != 1 {
		t.Fatalf("day-1 answer recorded %d sso-sign-in K links, want 1", kLinks)
	}

	// Day 2: the person signs in again, same key, 23 hours later.
	si2 := signInFact("f2", timeline.SessionSSOFederate, created.Add(23*time.Hour))
	store1(t, d, nil, si2)
	res := mustUpdate(t, d, UpdateOptions{StoredConfig: true, NoFill: true}, ModeIncremental)
	if res.Reopened[string(store.LinkAccessKey)] != 0 {
		t.Errorf("next-day sign-in reopened %d day-1 answers: %+v", res.Reopened[string(store.LinkAccessKey)], res.Reopened)
	}

	// A sign-in record delivered late, for the same time as the day-1
	// session, must reopen e1.
	siLate := signInFact("f-late", timeline.SessionSSORoleCredentials, created.Add(2*time.Second))
	store1(t, d, nil, siLate)
	res = mustUpdate(t, d, UpdateOptions{StoredConfig: true, NoFill: true}, ModeIncremental)
	if res.Reopened[string(store.LinkAccessKey)] != 1 {
		t.Errorf("late sign-in reopened %d answers, want 1: %+v", res.Reopened[string(store.LinkAccessKey)], res.Reopened)
	}
	same(t, d, Config{}, nil)
}

// A session record delivered late, issued before the call it signed, still
// reopens the call joined by ARN and fills in the attribution.
func TestLateSessionStillReopens(t *testing.T) {
	d := answerDB(t)
	arn := "arn:aws:sts::111111111111:assumed-role/deploy/stable"
	e1 := callRow("e1", 300, timeline.Actor{Type: "AssumedRole", SourceIdentity: arn,
		IssuerARN: "arn:aws:iam::111111111111:role/deploy", AccessKeyID: "ASIAEXAMPLEOTHER0001", AssertedIdentity: "stable"})
	store1(t, d, []timeline.Row{userRow("t0", "carol", "update", `[{"key":"owner","value":"carol@example.com"}]`, 0), e1})
	mustUpdate(t, d, UpdateOptions{}, ModeFill)
	before := actorOf(same(t, d, Config{}, nil), "e1")
	if before != "unknown  unattributed" {
		t.Fatalf("e1 before its session: %s", before)
	}
	// The session that signed it arrives a day later in ingest order, with
	// an issue time before e1.
	s1 := carolSession("s2", "ASIAEXAMPLEKEY000009")
	s1.RoleARN, s1.SessionName, s1.SessionARN = "arn:aws:iam::111111111111:role/deploy", "stable", arn
	store1(t, d, nil, s1)
	res := mustUpdate(t, d, UpdateOptions{StoredConfig: true, NoFill: true}, ModeIncremental)
	if res.Reopened[string(store.LinkSessionARN)] != 1 {
		t.Errorf("late session reopened %d answers, want 1: %+v", res.Reopened[string(store.LinkSessionARN)], res.Reopened)
	}
	if after := actorOf(same(t, d, Config{}, nil), "e1"); after != "person carol@example.com "+RuleSessionARN {
		t.Fatalf("e1 after its late session: %s", after)
	}
}

// A Reopens-hook link that names the same session ARN as a changed
// session keeps the session kind's attribution, as the base links map did.
func TestReopenHookSharingSessionLinkKeepsKind(t *testing.T) {
	d := answerDB(t)
	arn := "arn:aws:sts::111111111111:assumed-role/deploy/stable"
	s1 := timeline.Session{Tenant: "111111111111", EventID: "s1", Kind: timeline.SessionAssumeRole,
		AccessKeyID: "ASIAEXAMPLEKEY000001", RoleARN: "arn:aws:iam::111111111111:role/deploy",
		SessionName: "stable", SessionARN: arn, IssuedAt: t0, Expires: t0.Add(time.Hour),
		Caller: timeline.Actor{Type: "IAMUser", SourceIdentity: carol, AccessKeyID: "AKIAEXAMPLECAROL0001"}}
	e1 := callRow("e1", 300, timeline.Actor{Type: "AssumedRole", SourceIdentity: arn,
		IssuerARN: s1.RoleARN, AccessKeyID: "ASIAEXAMPLEOTHER0001", AssertedIdentity: "stable"})
	store1(t, d, []timeline.Row{e1}, s1)
	mustUpdate(t, d, UpdateOptions{}, ModeFill)
	s2 := s1
	s2.EventID, s2.AccessKeyID = "s2", "ASIAEXAMPLEKEY000002"
	s2.IssuedAt, s2.Expires = t0.Add(2*time.Hour), t0.Add(3*time.Hour)
	store1(t, d, nil, s2)
	reopen := func(context.Context, string, int64, int64) ([]store.Link, error) {
		return []store.Link{{Kind: store.LinkSessionARN, Value: arn}}, nil
	}
	res := mustUpdate(t, d, UpdateOptions{StoredConfig: true, NoFill: true, Reopens: reopen}, ModeIncremental)
	if res.Reopened[string(store.LinkSessionARN)] != 1 || res.Reopened["reopen"] != 0 {
		t.Errorf("Reopened = %+v, want A=1 and reopen=0", res.Reopened)
	}
	same(t, d, Config{}, nil)
}

// Incremental reports new changes separately from stored answers reopened
// by a link, in the result and telemetry.
func TestIncrementalReportsNewAndReopened(t *testing.T) {
	d := answerDB(t)
	tel := &IncrTelemetry{}
	store1(t, d, []timeline.Row{carolCall("e1", 1), carolCall("e2", 2)})
	mustUpdate(t, d, UpdateOptions{Tel: tel}, ModeFill)
	store1(t, d, []timeline.Row{userRow("t1", "carol", "update", `[{"key":"owner","value":"carol@example.com"}]`, 3), carolCall("e3", 4)})
	res := mustUpdate(t, d, UpdateOptions{StoredConfig: true, NoFill: true, Tel: tel}, ModeIncremental)
	if res.New != 2 || res.ReopenedExisting != 2 || res.Reopened["row"] != 2 || res.Reopened[string(store.LinkIAMUser)] != 2 {
		t.Errorf("counts: New %d, ReopenedExisting %d, Reopened %v", res.New, res.ReopenedExisting, res.Reopened)
	}
	if res.Attributed != 4 {
		t.Errorf("wrote %d answers, want 4", res.Attributed)
	}
	snap := tel.Snapshot()
	if snap["answers_new"].(uint64) != 2 || snap["answers_reopened"].(uint64) != 2 {
		t.Errorf("telemetry: answers_new %v, answers_reopened %v", snap["answers_new"], snap["answers_reopened"])
	}
	same(t, d, Config{}, nil)
}
