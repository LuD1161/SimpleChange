package pgstore

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// TestIngestSequenceGuard checks the refusals an older writer meets
// (ADR-0022 section 2): an insert that does not carry an ingest sequence
// number, and an update that does not raise it. The runtime role is the
// writer, as ingest is.
func TestIngestSequenceGuard(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	refused := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: no error", what)
		}
		if code := sqlState(err); code != "0A000" {
			t.Fatalf("%s: SQLSTATE %q (%v), want feature_not_supported", what, code, err)
		}
		if !strings.Contains(err.Error(), "upgrade simple-change") {
			t.Fatalf("%s: %v does not tell the operator to upgrade", what, err)
		}
	}

	// Inserts of an older binary: no ingest_seq, and an explicit 0.
	refused("row insert without ingest_seq", func() error {
		_, err := d.pool.Exec(ctx, `INSERT INTO sc_timeline_rows (org_id, source, source_tenant, source_event_id, subject, occurred_at, observed_at, actor, facts_hash)
VALUES ('o', 'aws.cloudtrail', '111111111111', 'e1', 's', '2026-12-01T00:00:00Z', now(), '{}', '\x00')`)
		return err
	}())
	refused("row insert with 0", func() error {
		_, err := d.pool.Exec(ctx, `INSERT INTO sc_timeline_rows (org_id, source, source_tenant, source_event_id, subject, occurred_at, observed_at, actor, facts_hash, ingest_seq)
VALUES ('o', 'aws.cloudtrail', '111111111111', 'e1', 's', '2026-12-01T00:00:00Z', now(), '{}', '\x00', 0)`)
		return err
	}())
	refused("session insert without ingest_seq", func() error {
		_, err := d.pool.Exec(ctx, `INSERT INTO sc_sessions (org_id, tenant, kind, role, arn_prefix, provider, caller_ref, issued_at, expires, event_key,
  access_key_id, session_name, arn_tail, caller, subject)
VALUES ('o', 0, 0, 0, 0, 0, 0, '2026-12-01T00:00:00Z', NULL, decode(md5('s1'), 'hex'), 'ASIAEXAMPLE0000001', '', '', '', '')`)
		return err
	}())

	// A normal write through the store carries the number.
	r := storetest.Row("111111111111", "e1", "s1", 0)
	s := storetest.Session("s1", "ASIAEXAMPLE0000001", 0)
	if _, err := d.ReplaceEvents(ctx, []store.EventBatch{
		{Key: r.EventKey(), Rows: []timeline.Row{r}, Sessions: []timeline.Session{s}},
	}); err != nil {
		t.Fatal(err)
	}
	// A content update that keeps the number is refused; one that raises
	// it is a newer writer and goes through.
	refused("row update without a new ingest_seq", func() error {
		_, err := d.pool.Exec(ctx, `UPDATE sc_timeline_rows SET action = 'x' WHERE org_id = 'o' AND source_event_id = 'e1'`)
		return err
	}())
	if _, err := d.pool.Exec(ctx, `UPDATE sc_timeline_rows SET action = 'x', ingest_seq = nextval('sc_ingest_seq') WHERE org_id = 'o' AND source_event_id = 'e1'`); err != nil {
		t.Fatalf("row update with a new ingest_seq: %v", err)
	}
	refused("session update without a new ingest_seq", func() error {
		_, err := d.pool.Exec(ctx, `UPDATE sc_sessions SET session_name = 'x' WHERE org_id = 'o' AND access_key_id = 'ASIAEXAMPLE0000001'`)
		return err
	}())
	if _, err := d.pool.Exec(ctx, `UPDATE sc_sessions SET session_name = 'y', ingest_seq = nextval('sc_ingest_seq') WHERE org_id = 'o' AND access_key_id = 'ASIAEXAMPLE0000001'`); err != nil {
		t.Fatalf("session update with a new ingest_seq: %v", err)
	}
}

// Retention (db prune) deletes the stored answers of events before the
// window, writes the name-only IAM user links its deleted rows carried, and
// drops deletion records the mark passed (ADR-0022 section 4).
func TestPruneDeletesAnswersAndWritesUsers(t *testing.T) {
	d, db := migrated(t)
	ctx := context.Background()
	tel := &Telemetry{}
	m := open(t, db.migrateURL, tel)
	old := rowAt("old1", "arn:aws:iam::111111111111:user/build-bot", time.Date(2024, 10, 3, 12, 0, 0, 0, time.UTC))
	newer := rowAt("new1", "arn:aws:s3:::example-bucket", time.Date(2025, 1, 20, 12, 0, 0, 0, time.UTC))
	if _, err := d.ReplaceEvents(ctx, []store.EventBatch{
		{Key: old.EventKey(), Rows: []timeline.Row{old}},
		{Key: newer.EventKey(), Rows: []timeline.Row{newer}},
	}); err != nil {
		t.Fatal(err)
	}
	oldAns := store.StoredAnswer{AnswerKey: store.AnswerKey{Key: old.EventKey(), OccurredAt: old.OccurredAt}, Answer: []byte("old")}
	newAns := store.StoredAnswer{AnswerKey: store.AnswerKey{Key: newer.EventKey(), OccurredAt: newer.OccurredAt}, Answer: []byte("new")}
	if err := d.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{oldAns, newAns}}); err != nil {
		t.Fatal(err)
	}
	// One deletion record from before the mark: prune removes it.
	oldRecord := store.Link{Kind: store.LinkAccessKey, Value: "ASIAKEY0000000000001"}
	if err := d.PutReopens(ctx, "o", []store.Link{oldRecord}); err != nil {
		t.Fatal(err)
	}
	mark, err := d.TopSeq(ctx, "o")
	if err != nil {
		t.Fatal(err)
	}
	meta := store.AttrMeta{Mark: mark, Engine: "e", Config: "c"}
	if err := d.PutAnswers(ctx, "o", store.AnswerWrite{Meta: &meta}); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Prune(ctx, time.Date(2024, 12, 1, 0, 0, 0, 0, time.UTC), true, 0); err != nil {
		t.Fatal(err)
	}
	// Only the answer of the event after the window remains.
	var got []string
	from := store.AnswerKey{Key: timeline.EventKey{Org: "o"}, OccurredAt: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)}
	to := store.AnswerKey{Key: timeline.EventKey{Org: "o", EventID: "~", Source: "~", Tenant: "~"}, OccurredAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	if err := d.AnswersBetween(ctx, "o", from, to, func(a *store.StoredAnswer) error {
		got = append(got, a.Key.EventID+"="+string(a.Answer))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"new1=new"}) {
		t.Errorf("answers after prune %v, want only new1", got)
	}
	// The deleted IAM user's link is a new deletion record; the old one is gone.
	top, err := d.TopSeq(ctx, "o")
	if err != nil {
		t.Fatal(err)
	}
	var links []store.Link
	if err := d.ChangedReopens(ctx, "o", 0, top, func(l store.Link) error {
		links = append(links, l)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := []store.Link{{Kind: store.LinkIAMUser, Value: "arn:aws:iam::111111111111:user/build-bot"}}
	if !slices.Equal(links, want) {
		t.Errorf("deletion records %v, want %v", links, want)
	}
	if snap := tel.Snapshot(); snap["answers_pruned"] != uint64(1) {
		t.Errorf("telemetry %v", snap)
	}
}

// Session cleanup writes a deletion record when a session it deletes
// carried a link a stored answer recorded (ADR-0022 section 4), in the
// delete transaction with a new sequence number.
func TestSessionPruneWritesReopen(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	t0 := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	old := storetest.Session("old-0", "ASIAOLDKEY000001", 0)
	old.IssuedAt = t0
	recent := storetest.Session("recent-0", "ASIARECENT000001", 0)
	recent.IssuedAt = t0.Add(96 * time.Hour)
	r := storetest.Row("111111111111", "chg-1", "arn:aws:s3:::example-bucket", 0)
	r.OccurredAt = t0.Add(10 * time.Minute)
	if _, err := d.ReplaceEvents(ctx, []store.EventBatch{
		{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: old.Tenant, EventID: old.EventID}, SessionsOnly: true, Sessions: []timeline.Session{old}},
		{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: recent.Tenant, EventID: recent.EventID}, SessionsOnly: true, Sessions: []timeline.Session{recent}},
		{Key: r.EventKey(), Rows: []timeline.Row{r}},
	}); err != nil {
		t.Fatal(err)
	}
	link := store.Link{Kind: store.LinkAccessKey, Value: old.AccessKeyID}
	ans := store.StoredAnswer{AnswerKey: store.AnswerKey{Key: r.EventKey(), OccurredAt: r.OccurredAt}, Answer: []byte("a"), Links: []store.Link{link}}
	meta := store.AttrMeta{Mark: 0, Engine: "e", Config: "c"}
	if err := d.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{ans}, Meta: &meta}); err != nil {
		t.Fatal(err)
	}
	before, err := d.TopSeq(ctx, "o")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.PruneSessions(ctx, "o", store.SessionPruneOptions{Grace: 24 * time.Hour}); err != nil {
		t.Fatal(err)
	}
	after, err := d.TopSeq(ctx, "o")
	if err != nil {
		t.Fatal(err)
	}
	if after <= before {
		t.Fatalf("top did not move: %d then %d", before, after)
	}
	var links []store.Link
	if err := d.ChangedReopens(ctx, "o", before, after, func(l store.Link) error {
		links = append(links, l)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(links, []store.Link{link}) {
		t.Errorf("deletion records %v, want [%v]", links, link)
	}
	if snap := d.tel.Snapshot(); snap["answer_reopens"] != uint64(1) {
		t.Errorf("telemetry %v", snap)
	}
}

// Manual actor rows are append-only: a direct delete or a non-revoke update
// is refused even for the runtime role, which has table DML (ADR-0022
// section 5).
func TestManualActorRowsAppendOnly(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	id, err := d.PutManualActor(ctx, "o", store.ManualActor{Principal: "222222222222", PrincipalKind: "account",
		ActorKind: "service", ActorID: "backup", Reason: "vendor", SetBy: "admin@example.com", SetAt: time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.pool.Exec(ctx, `DELETE FROM sc_attr_manual WHERE org_id = 'o' AND id = $1`, id); sqlState(err) != "0A000" {
		t.Errorf("delete: %v, want feature_not_supported", err)
	}
	if _, err := d.pool.Exec(ctx, `UPDATE sc_attr_manual SET reason = 'changed' WHERE org_id = 'o' AND id = $1`, id); sqlState(err) != "0A000" {
		t.Errorf("update of a field: %v, want feature_not_supported", err)
	}
	if err := d.RevokeManualActor(ctx, "o", id, "admin@example.com", time.Date(2026, 11, 1, 1, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, err := d.pool.Exec(ctx, `UPDATE sc_attr_manual SET revoked_by = 'other@example.com', revoked_at = 1 WHERE org_id = 'o' AND id = $1`, id); sqlState(err) != "0A000" {
		t.Errorf("second revoke by SQL: %v, want feature_not_supported", err)
	}
}

// A database migrated by a newer binary is readable but refuses writes
// (ADR-0022 writer schema version): CheckWritable returns ErrSchemaAhead
// when the schema_migrations top is past this binary's last migration.
func TestCheckWritableRefusesSchemaAhead(t *testing.T) {
	d, db := migrated(t)
	ctx := context.Background()
	if _, err := d.CheckWritable(ctx); err != nil {
		t.Fatalf("current schema: %v", err)
	}
	m := open(t, db.migrateURL, nil)
	if _, err := m.pool.Exec(ctx, `INSERT INTO schema_migrations (version_id, is_applied) VALUES ($1, true)`, latestVersion+1); err != nil {
		t.Fatal(err)
	}
	if _, err := d.CheckSchema(ctx); err != nil {
		t.Fatalf("reading a newer schema: %v", err)
	}
	if _, err := d.CheckWritable(ctx); !errors.Is(err, ErrSchemaAhead) {
		t.Fatalf("write check: %v, want ErrSchemaAhead", err)
	}
}

// Prune drops whole monthly partitions only, so with a mid-month start the
// current month's rows stay: their stored answers and IAM user links must
// stay too, and only the dropped month's go.
func TestPruneMidMonthKeepsCurrentMonthAnswers(t *testing.T) {
	d, db := migrated(t)
	ctx := context.Background()
	m := open(t, db.migrateURL, nil)
	old := rowAt("old1", "arn:aws:iam::111111111111:user/build-bot", time.Date(2024, 11, 20, 12, 0, 0, 0, time.UTC))
	kept := rowAt("kept1", "arn:aws:s3:::example-bucket", time.Date(2024, 12, 5, 12, 0, 0, 0, time.UTC))
	if _, err := d.ReplaceEvents(ctx, []store.EventBatch{
		{Key: old.EventKey(), Rows: []timeline.Row{old}},
		{Key: kept.EventKey(), Rows: []timeline.Row{kept}},
	}); err != nil {
		t.Fatal(err)
	}
	oldAns := store.StoredAnswer{AnswerKey: store.AnswerKey{Key: old.EventKey(), OccurredAt: old.OccurredAt}, Answer: []byte("old")}
	keptAns := store.StoredAnswer{AnswerKey: store.AnswerKey{Key: kept.EventKey(), OccurredAt: kept.OccurredAt}, Answer: []byte("kept")}
	if err := d.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{oldAns, keptAns}}); err != nil {
		t.Fatal(err)
	}
	meta := store.AttrMeta{Mark: 0, Engine: "e", Config: "c"}
	if err := d.PutAnswers(ctx, "o", store.AnswerWrite{Meta: &meta}); err != nil {
		t.Fatal(err)
	}
	// Start mid-month: November's partition is dropped; December's stays.
	if _, err := m.Prune(ctx, time.Date(2024, 12, 15, 0, 0, 0, 0, time.UTC), true, 0); err != nil {
		t.Fatal(err)
	}
	var got []string
	from := store.AnswerKey{Key: timeline.EventKey{Org: "o"}, OccurredAt: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)}
	to := store.AnswerKey{Key: timeline.EventKey{Org: "o", EventID: "~", Source: "~", Tenant: "~"}, OccurredAt: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)}
	if err := d.AnswersBetween(ctx, "o", from, to, func(a *store.StoredAnswer) error {
		got = append(got, a.Key.EventID+"="+string(a.Answer))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []string{"kept1=kept"}) {
		t.Errorf("answers after mid-month prune %v, want only kept1", got)
	}
	// Only the dropped month's IAM user is a deletion record.
	top, err := d.TopSeq(ctx, "o")
	if err != nil {
		t.Fatal(err)
	}
	var links []store.Link
	if err := d.ChangedReopens(ctx, "o", 0, top, func(l store.Link) error {
		links = append(links, l)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := []store.Link{{Kind: store.LinkIAMUser, Value: "arn:aws:iam::111111111111:user/build-bot"}}
	if !slices.Equal(links, want) {
		t.Errorf("deletion records %v, want %v", links, want)
	}
}

// AnswersByLinkRange returns only the answers in [from, to), like the
// SQLite query.
func TestAnswersByLinkRange(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	link := store.Link{Kind: store.LinkAccessKey, Value: "ASIAEXAMPLERANGE0001"}
	t0 := time.Date(2026, 10, 25, 12, 0, 0, 0, time.UTC)
	var put []store.StoredAnswer
	for i := 0; i < 5; i++ {
		put = append(put, store.StoredAnswer{
			AnswerKey: store.AnswerKey{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail,
				Tenant: "111111111111", EventID: fmt.Sprintf("e%d", i)}, OccurredAt: t0.Add(time.Duration(i) * time.Second)},
			Answer: []byte("a"), Links: []store.Link{link},
		})
	}
	if err := d.PutAnswers(ctx, "o", store.AnswerWrite{Put: put}); err != nil {
		t.Fatal(err)
	}
	var got []string
	if err := d.AnswersByLinkRange(ctx, "o", link, t0.Add(time.Second), t0.Add(4*time.Second), func(k timeline.EventKey) error {
		got = append(got, k.EventID)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	if want := []string{"e1", "e2", "e3"}; !slices.Equal(got, want) {
		t.Errorf("range = %v, want %v", got, want)
	}
}
