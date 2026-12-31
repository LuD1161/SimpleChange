package attrib

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

func answerDB(t *testing.T) *sqlitestore.DB {
	t.Helper()
	d, err := sqlitestore.Open(ctx, filepath.Join(t.TempDir(), "sc.db"), sqlitestore.Options{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	return d
}

const carol = "arn:aws:iam::111111111111:user/carol"

// callRow is a write to bucket b by actor a.
func callRow(id string, sec int, a timeline.Actor) timeline.Row {
	return timeline.Row{OrgID: "o", Source: timeline.SourceCloudTrail, SourceTenant: "111111111111", SourceEventID: id,
		Subject: "arn:aws:s3:::bucket-" + id, OccurredAt: t0.Add(time.Duration(sec) * time.Second),
		Outcome: timeline.OutcomeSuccess, Action: "update", SourceAction: "PutBucketPolicy", Actor: a}
}

func carolCall(id string, sec int) timeline.Row {
	return callRow(id, sec, timeline.Actor{Type: "IAMUser", SourceIdentity: carol, AccessKeyID: "AKIAEXAMPLECAROL0001"})
}

// roleCall is a call by a session of role r signed with key.
func roleCall(id string, sec int, key string) timeline.Row {
	return callRow(id, sec, timeline.Actor{Type: "AssumedRole", SourceIdentity: "arn:aws:sts::111111111111:assumed-role/deploy/s-" + key,
		IssuerARN: "arn:aws:iam::111111111111:role/deploy", AccessKeyID: key, AssertedIdentity: "s-" + key})
}

// carolSession is the AssumeRole by carol that issued key.
func carolSession(id, key string, sec int) timeline.Session {
	return timeline.Session{Tenant: "111111111111", EventID: id, Kind: timeline.SessionAssumeRole, AccessKeyID: key,
		RoleARN: "arn:aws:iam::111111111111:role/deploy", SessionName: "s-" + key,
		SessionARN: "arn:aws:sts::111111111111:assumed-role/deploy/s-" + key,
		IssuedAt:   t0.Add(time.Duration(sec) * time.Second), Expires: t0.Add(time.Duration(sec)*time.Second + time.Hour),
		Caller: timeline.Actor{Type: "IAMUser", SourceIdentity: carol, AccessKeyID: "AKIAEXAMPLECAROL0001"}}
}

func store1(t *testing.T, st store.Store, rows []timeline.Row, sessions ...timeline.Session) {
	t.Helper()
	var b []store.EventBatch
	for _, r := range rows {
		b = append(b, store.EventBatch{Key: r.EventKey(), Rows: []timeline.Row{r}})
	}
	for _, s := range sessions {
		b = append(b, store.EventBatch{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: s.Tenant, EventID: s.EventID},
			SessionsOnly: true, Sessions: []timeline.Session{s}})
	}
	if _, err := st.ReplaceEvents(ctx, b); err != nil {
		t.Fatal(err)
	}
}

// same checks that the stored answers print what the full engine does.
func same(t *testing.T, d *sqlitestore.DB, cfg Config, owners OwnerMap) []Event {
	t.Helper()
	if ok, why, err := Ready(ctx, d, "o", cfg); err != nil || !ok {
		t.Fatalf("not ready: %s %v", why, err)
	}
	full, err := NewForStore(ctx, d, "o", Options{Owners: owners})
	if err != nil {
		t.Fatal(err)
	}
	var want, got bytes.Buffer
	if err := EachEvent(ctx, d, "o", full, func(ev *Event) error { return json.NewEncoder(&want).Encode(ev) }); err != nil {
		t.Fatal(err)
	}
	read, err := NewForStore(ctx, d, "o", Options{Owners: owners})
	if err != nil {
		t.Fatal(err)
	}
	tel := &IncrTelemetry{}
	var evs []Event
	if err := EachStoredEvent(ctx, d, d, "o", read, tel, func(ev *Event) error {
		evs = append(evs, *ev)
		return json.NewEncoder(&got).Encode(ev)
	}); err != nil {
		t.Fatal(err)
	}
	if got.String() != want.String() {
		t.Fatalf("stored answers differ from the full engine:\nstored %s\nfull   %s", got.String(), want.String())
	}
	if tel.ReadLive.Load() != 0 {
		t.Errorf("%d events attributed in full on read", tel.ReadLive.Load())
	}
	return evs
}

func actorOf(evs []Event, id string) string {
	for _, e := range evs {
		if e.SourceEventID == id {
			return string(e.Attribution.ActorKind) + " " + e.Attribution.ActorID + " " + e.Attribution.Rule
		}
	}
	return "missing"
}

func mustUpdate(t *testing.T, d *sqlitestore.DB, o UpdateOptions, mode string) UpdateResult {
	t.Helper()
	res, err := Update(ctx, d, d, "o", o)
	if err != nil {
		t.Fatal(err)
	}
	if res.Mode != mode {
		t.Fatalf("mode %s, want %s (%+v)", res.Mode, mode, res)
	}
	return res
}

// Each reopen trigger: a later owner tag (IAM user link), a session that
// arrives after the calls it signed (access key link), a deleted event,
// and an engine version change.
func TestUpdateReopensAndMatchesFullPass(t *testing.T) {
	d := answerDB(t)
	tel := &IncrTelemetry{}
	o := UpdateOptions{Tel: tel}
	store1(t, d, []timeline.Row{carolCall("e1", 1), roleCall("e2", 2, "ASIAEXAMPLEKEY000001")})
	// Ingest leaves the first fill to timeline attribute.
	mustUpdate(t, d, UpdateOptions{StoredConfig: true, NoFill: true}, ModeSkipped)
	mustUpdate(t, d, o, ModeFill)
	evs := same(t, d, Config{}, nil)
	if got := actorOf(evs, "e1"); got != "unknown  unattributed" {
		t.Fatalf("e1 before the tag: %s", got)
	}
	mustUpdate(t, d, o, ModeCurrent)

	// carol gets an owner tag: e1 is reopened through her IAM user link.
	store1(t, d, []timeline.Row{userRow("t1", "carol", "update", `[{"key":"owner","value":"carol@example.com"}]`, 3)})
	res := mustUpdate(t, d, UpdateOptions{StoredConfig: true, NoFill: true, Tel: tel}, ModeIncremental)
	if res.Reopened["U"] == 0 || res.Lookups == 0 {
		t.Errorf("no IAM user reopen: %+v", res)
	}
	evs = same(t, d, Config{}, nil)
	if got := actorOf(evs, "e1"); got != "person carol@example.com iam_user_owner_tag" {
		t.Fatalf("e1 after the tag: %s", got)
	}
	// The session that issued e2's key arrives late: e2 is reopened
	// through its access key link and walks back to carol.
	store1(t, d, nil, carolSession("s1", "ASIAEXAMPLEKEY000001", 0))
	res = mustUpdate(t, d, o, ModeIncremental)
	if res.Reopened["K"] == 0 {
		t.Errorf("no access key reopen: %+v", res)
	}
	evs = same(t, d, Config{}, nil)
	if got := actorOf(evs, "e2"); got == "missing" || got[:6] != "person" {
		t.Fatalf("e2 after its session: %s", got)
	}
	// The Reopens hook's links go through the same lookups.
	called := 0
	o.Reopens = func(_ context.Context, org string, after, upTo int64) ([]store.Link, error) {
		called++
		return []store.Link{{Kind: store.LinkAccessKey, Value: "ASIAEXAMPLEKEY000001"}}, nil
	}
	store1(t, d, []timeline.Row{carolCall("e3", 4)})
	res = mustUpdate(t, d, o, ModeIncremental)
	if called != 1 || res.Reopened["reopen"] != 1 || res.Reopened["row"] != 1 {
		t.Errorf("reopen hook: called %d, %+v", called, res)
	}
	same(t, d, Config{}, nil)
	o.Reopens = func(context.Context, string, int64, int64) ([]store.Link, error) { return nil, errors.New("boom") }
	store1(t, d, []timeline.Row{carolCall("e4", 5)})
	if _, err := Update(ctx, d, d, "o", o); err == nil {
		t.Error("a failing Reopens hook did not fail the run")
	}
	o.Reopens = nil
	mustUpdate(t, d, o, ModeIncremental)
	same(t, d, Config{}, nil)

	// An engine version change rebuilds.
	m, _, _ := d.AttrMeta(ctx, "o")
	old := m
	m.Engine = "attrib-0"
	if err := d.PutAnswers(ctx, "o", store.AnswerWrite{Meta: &m, Expect: &old}); err != nil {
		t.Fatal(err)
	}
	if ok, why, _ := Ready(ctx, d, "o", Config{}); ok || why == "" {
		t.Error("another engine version read as ready")
	}
	mustUpdate(t, d, UpdateOptions{StoredConfig: true, NoFill: true}, ModeSkipped)
	mustUpdate(t, d, o, ModeRebuild)
	same(t, d, Config{}, nil)
	snap := tel.Snapshot()
	if snap["runs"].(map[string]uint64)[ModeIncremental] == 0 || snap["answers_written"].(uint64) == 0 || snap["errors"].(uint64) != 1 {
		t.Errorf("telemetry %v", snap)
	}
}

// A configuration change rebuilds, or reopens the links ConfigLinks names.
func TestUpdateConfigChange(t *testing.T) {
	d := answerDB(t)
	store1(t, d, []timeline.Row{carolCall("e1", 1), carolCall("e2", 2)})
	mustUpdate(t, d, UpdateOptions{}, ModeFill)
	owners := OwnerMap{carol: "boss@example.com"}
	cfg := NewConfig(nil, owners)
	if ok, why, _ := Ready(ctx, d, "o", cfg); ok || why == "" {
		t.Error("another configuration read as ready")
	}
	// By default the change is a link diff: carol's two answers reopen.
	res := mustUpdate(t, d, UpdateOptions{Config: cfg}, ModeIncremental)
	if res.Reopened["config"] != 2 || !res.ConfigChanged {
		t.Errorf("config diff %+v", res)
	}
	evs := same(t, d, cfg, owners)
	if got := actorOf(evs, "e1"); got != "person boss@example.com iam_user_owner_tag" {
		t.Fatalf("e1 with --owners: %s", got)
	}
	// A hook that declines rebuilds.
	mustUpdate(t, d, UpdateOptions{Config: NewConfig([]string{"arn:aws:iam::111111111111:role/team/Bot"}, owners),
		ConfigLinks: func(Config, Config) ([]store.Link, bool) { return nil, false }}, ModeRebuild)
	if got := ConfigLinks(NewConfig([]string{"arn:aws:iam::111111111111:role/team/Bot"}, owners), cfg); len(got) != 1 ||
		got[0] != (store.Link{Kind: store.LinkRole, Value: "arn:aws:iam::111111111111:role/bot"}) {
		t.Errorf("platform role diff %v", got)
	}
	mustUpdate(t, d, UpdateOptions{Config: cfg}, ModeIncremental)
	// Back, through the hook: only carol's answers are reopened.
	res = mustUpdate(t, d, UpdateOptions{ConfigLinks: func(old, cur Config) ([]store.Link, bool) {
		if old.Owners[carol] != "boss@example.com" || len(cur.Owners) != 0 {
			t.Errorf("hook got %+v -> %+v", old, cur)
		}
		return []store.Link{{Kind: store.LinkIAMUser, Value: carol}}, true
	}}, ModeIncremental)
	if res.Reopened["config"] != 2 {
		t.Errorf("config reopen %+v", res)
	}
	same(t, d, Config{}, nil)
	// Ingest keeps the stored configuration.
	store1(t, d, []timeline.Row{carolCall("e3", 3)})
	mustUpdate(t, d, UpdateOptions{StoredConfig: true, NoFill: true, Config: cfg}, ModeIncremental)
	same(t, d, Config{}, nil)
}

// failingAnswers fails the nth PutAnswers, as a fill killed part-way.
type failingAnswers struct {
	*sqlitestore.DB
	n int
}

func (f *failingAnswers) PutAnswers(ctx context.Context, org string, w store.AnswerWrite) error {
	f.n--
	if f.n == 0 {
		return errors.New("killed")
	}
	return f.DB.PutAnswers(ctx, org, w)
}

// A fill commits in batches and resumes after the last one committed.
func TestFillResumesInBatches(t *testing.T) {
	d := answerDB(t)
	var rows []timeline.Row
	for i := range 7 {
		rows = append(rows, carolCall("e"+string(rune('a'+i)), i))
	}
	store1(t, d, rows)
	f := &failingAnswers{DB: d, n: 4} // meta, batch 1, batch 2, then killed
	if _, err := Update(ctx, d, f, "o", UpdateOptions{Batch: 2}); err == nil {
		t.Fatal("the killed fill did not fail")
	}
	if ok, why, _ := Ready(ctx, d, "o", Config{}); ok || why != "the first fill of the stored answers has not finished" {
		t.Errorf("half a fill: ready %v %q", ok, why)
	}
	m, _, _ := d.AttrMeta(ctx, "o")
	s, err := decodeState(m.State)
	if err != nil || s.Fill == nil || s.Fill.Key.EventID != "ed" {
		t.Fatalf("fill state %+v %v", s, err)
	}
	mustUpdate(t, d, UpdateOptions{StoredConfig: true, NoFill: true}, ModeSkipped)
	res := mustUpdate(t, d, UpdateOptions{Batch: 2}, ModeFill)
	if res.Attributed != 3 {
		t.Errorf("resumed fill wrote %d answers, want the 3 left", res.Attributed)
	}
	same(t, d, Config{}, nil)
	// A half fill under another configuration starts over.
	f = &failingAnswers{DB: d, n: 3}
	m, _, _ = d.AttrMeta(ctx, "o")
	old := m
	m.Engine = "attrib-0"
	if err := d.PutAnswers(ctx, "o", store.AnswerWrite{Meta: &m, Expect: &old}); err != nil {
		t.Fatal(err)
	}
	if _, err := Update(ctx, d, f, "o", UpdateOptions{Batch: 2}); err == nil {
		t.Fatal("the killed rebuild did not fail")
	}
	cfg := NewConfig(nil, OwnerMap{carol: "x@example.com"})
	mustUpdate(t, d, UpdateOptions{Config: cfg, Batch: 2}, ModeRebuild)
	same(t, d, cfg, OwnerMap{carol: "x@example.com"})
}

// Large reopens go in batches before the mark.
func TestIncrementalBatches(t *testing.T) {
	d := answerDB(t)
	var rows []timeline.Row
	for i := range 5 {
		rows = append(rows, carolCall("e"+string(rune('a'+i)), i))
	}
	store1(t, d, rows)
	mustUpdate(t, d, UpdateOptions{}, ModeFill)
	store1(t, d, []timeline.Row{userRow("t1", "carol", "update", `[{"key":"owner","value":"carol@example.com"}]`, 9)})
	res := mustUpdate(t, d, UpdateOptions{Batch: 2}, ModeIncremental)
	if res.Attributed != 6 {
		t.Errorf("wrote %d answers, want 6", res.Attributed)
	}
	same(t, d, Config{}, nil)
}

func TestAnswerCodecAndHelpers(t *testing.T) {
	for _, b := range [][]byte{nil, {9}, {answerCodecV1, 0xff, 0x00}, {answerCodecDict, 0xff, 0x00}} {
		if _, _, err := decodeAnswer(b, nil); err == nil {
			t.Errorf("%x decoded", b)
		}
	}
	r := Result{ActorKind: KindPerson, ActorID: "carol@example.com", Rule: RuleSSOSession}
	raw := answerJSON(&r, signIn{kind: "k", evidence: "ev"})
	// The dictionary is whole answers of the first batch, up to 32 KiB.
	many := make([]store.StoredAnswer, 1000)
	for i := range many {
		many[i].Answer = raw
	}
	dict := answerDict(many)
	if len(dict) > answerDictMax || len(dict) < answerDictMax-len(raw) || len(dict)%len(raw) != 0 {
		t.Errorf("dictionary of %d bytes from %d-byte answers", len(dict), len(raw))
	}
	if d := answerDict(nil); d == nil || len(d) != 0 {
		t.Errorf("empty batch: %v", d)
	}
	withDict, plain := newAnswerCodec(dict).encode(raw), newAnswerCodec(nil).encode(raw)
	if len(withDict) >= len(plain) {
		t.Errorf("dictionary did not help: %d vs %d bytes", len(withDict), len(plain))
	}
	for name, c := range map[string]struct{ b, dict []byte }{"dict": {withDict, dict}, "no dict": {plain, nil}} {
		got, si, err := decodeAnswer(c.b, c.dict)
		if err != nil || got.ActorID != r.ActorID || got.Evidence == nil || si.kind != "k" || si.evidence != "ev" {
			t.Errorf("%s: round trip %+v %+v %v", name, got, si, err)
		}
	}
	if _, _, err := decodeAnswer(withDict, []byte("another dictionary")); err == nil {
		t.Error("decoded with the wrong dictionary")
	}
	if _, err := decodeState([]byte("{")); err == nil {
		t.Error("bad state decoded")
	}
	a := NewConfig([]string{"arn:aws:iam::111111111111:role/b", "arn:aws:iam::111111111111:role/a", "arn:aws:iam::111111111111:role/a", "bad"}, nil)
	b := NewConfig([]string{"arn:aws:iam::111111111111:role/a", "arn:aws:iam::111111111111:role/b"}, OwnerMap{})
	if a.Hash() != b.Hash() || len(a.PlatformRoles) != 2 {
		t.Errorf("config %+v %+v", a, b)
	}
	diff := roleDiff([]store.SessionRole{{RoleARN: "r1", Provider: "p"}, {RoleARN: "r2", Provider: "p"}},
		[]store.SessionRole{{RoleARN: "r2", Provider: "q"}, {RoleARN: "r3", Provider: "p"}})
	if !slices.Equal(diff, []string{"r1", "r2", "r3"}) {
		t.Errorf("role diff %v", diff)
	}
	var nilTel *IncrTelemetry
	nilTel.record(&UpdateResult{}, nil)
	nilTel.read(true)
	if nilTel.Snapshot() != nil {
		t.Error("nil telemetry snapshot")
	}
	if nameOnlyIAM("arn:aws:iam::111111111111:user/team/carol") != carol || nameOnlyIAM("x") != "x" {
		t.Error("nameOnlyIAM")
	}
}

// show, export and the web read stored answers through Attribute once
// ReadStored found them ready, with manual rows applied at read; a row on
// an IAM user reaches the calls of a role chain it started (the origin is
// stored with the answer).
func TestReadStoredAndManualRows(t *testing.T) {
	d := answerDB(t)
	store1(t, d, []timeline.Row{carolCall("e1", 1), roleCall("e2", 2, "ASIAEXAMPLEKEY000001")}, carolSession("s1", "ASIAEXAMPLEKEY000001", 0))
	mustUpdate(t, d, UpdateOptions{}, ModeFill)
	if _, err := d.PutManualActor(ctx, "o", store.ManualActor{Principal: carol, PrincipalKind: PrincipalIAMUser,
		ActorKind: "person", ActorID: "carol@example.com", Reason: "her key", SetBy: "admin@example.com", SetAt: t0}); err != nil {
		t.Fatal(err)
	}
	attribute := func(read bool) (map[string]Result, *IncrTelemetry) {
		e, err := NewForStore(ctx, d, "o", Options{})
		if err != nil {
			t.Fatal(err)
		}
		if err := e.LoadManual(ctx, d, "o", nil); err != nil {
			t.Fatal(err)
		}
		it := &IncrTelemetry{}
		if read {
			var w bytes.Buffer
			if err := e.ReadStored(ctx, d, "o", Config{}, &w, nil, it); err != nil || w.Len() != 0 {
				t.Fatalf("ReadStored: %v %q", err, w.String())
			}
		}
		out := map[string]Result{}
		for _, id := range []string{"e1", "e2"} {
			rows, err := d.EventRowsOf(ctx, timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: id})
			if err != nil {
				t.Fatal(err)
			}
			out[id] = e.Attribute(InputOf(rows))
		}
		if err := e.Err(); err != nil {
			t.Fatal(err)
		}
		return out, it
	}
	full, _ := attribute(false)
	stored, it := attribute(true)
	for id, want := range full {
		a, _ := json.Marshal(stored[id])
		b, _ := json.Marshal(want)
		if string(a) != string(b) {
			t.Errorf("%s: stored %s\nfull   %s", id, a, b)
		}
		if want.Rule != RuleManual {
			t.Errorf("%s: manual row not applied: %+v", id, want)
		}
	}
	if it.ReadStore.Load() != 2 || it.ReadLive.Load() != 0 {
		t.Errorf("reads: %d stored, %d full", it.ReadStore.Load(), it.ReadLive.Load())
	}
	// Not ready (a change since): the full engine, with the reason.
	store1(t, d, []timeline.Row{carolCall("e3", 3)})
	e, _ := NewForStore(ctx, d, "o", Options{})
	var w bytes.Buffer
	if err := e.ReadStored(ctx, d, "o", Config{}, &w, nil, nil); err != nil || !bytes.Contains(w.Bytes(), []byte("changes were stored")) {
		t.Errorf("not ready: %v %q", err, w.String())
	}
}

// An answer reopened for an event whose rows are all gone is removed.
func TestReopenedEventWithNoRowsIsDeleted(t *testing.T) {
	d := answerDB(t)
	store1(t, d, []timeline.Row{carolCall("e1", 1)})
	mustUpdate(t, d, UpdateOptions{}, ModeFill)
	ghost := store.StoredAnswer{AnswerKey: store.AnswerKey{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: "gone"}, OccurredAt: t0},
		Answer: []byte{answerCodecV1}, Links: []store.Link{{Kind: store.LinkAccessKey, Value: "ASIAEXAMPLEGONE00001"}}}
	if err := d.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{ghost}}); err != nil {
		t.Fatal(err)
	}
	if err := d.PutReopens(ctx, "o", []store.Link{{Kind: store.LinkAccessKey, Value: "ASIAEXAMPLEGONE00001"}}); err != nil {
		t.Fatal(err)
	}
	res := mustUpdate(t, d, UpdateOptions{Reopens: StoreReopens(d)}, ModeIncremental)
	if res.Deleted != 1 || res.Reopened["reopen"] != 1 {
		t.Errorf("%+v", res)
	}
	same(t, d, Config{}, nil)
	if StoreReopens(store.NewMemory()) != nil {
		t.Error("a store without deletion records has a Reopens hook")
	}
	if got := RoleLinkValue("arn:aws:iam::111111111111:role/Team/Deploy"); got != "arn:aws:iam::111111111111:role/deploy" {
		t.Errorf("role link %q", got)
	}
}

// Every stored_answers telemetry key has a description, so the generated
// docs/telemetry.md never lists a key without saying what it counts.
func TestIncrTelemetryFieldsDocumented(t *testing.T) {
	f := IncrTelemetryFields()
	if len(f) == 0 {
		t.Fatal("no fields")
	}
	for _, kv := range f {
		if !strings.HasPrefix(kv[0], "stored_answers.") || kv[1] == "" {
			t.Errorf("field %q: %q", kv[0], kv[1])
		}
	}
}
