package pgstore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// A statement that fails inside a stored-answer write rolls the whole
// write back: the answers, links and meta row stay as they were, so the
// next run starts again from the same mark.
func TestAnswerWritesFailInsideTransaction(t *testing.T) {
	d, db := migrated(t)
	owner := open(t, db.migrateURL, nil)
	ctx := context.Background()
	if _, err := owner.pool.Exec(ctx, `CREATE FUNCTION sc_test_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected'; END $$`); err != nil {
		t.Fatal(err)
	}
	key := func(id string) store.AnswerKey {
		return store.AnswerKey{
			Key:        timeline.EventKey{Org: org, Source: timeline.SourceCloudTrail, Tenant: acct, EventID: id},
			OccurredAt: time.Date(2026, 10, 25, 0, 0, 1, 0, time.UTC),
		}
	}
	k1 := store.Link{Kind: store.LinkAccessKey, Value: "ASIAEXAMPLE1"}
	if err := d.PutAnswers(ctx, org, store.AnswerWrite{Put: []store.StoredAnswer{{AnswerKey: key("e1"), Answer: []byte{1}, Links: []store.Link{k1}}},
		Meta: &store.AttrMeta{Mark: 1, Engine: "e", Config: "c"}}); err != nil {
		t.Fatal(err)
	}
	fresh := store.Link{Kind: store.LinkRole, Value: "111111111111/new"}
	putNew := func() error {
		return d.PutAnswers(ctx, org, store.AnswerWrite{Put: []store.StoredAnswer{{AnswerKey: key("e2"), Answer: []byte{2}, Links: []store.Link{fresh}}}})
	}
	del := func() error {
		return d.PutAnswers(ctx, org, store.AnswerWrite{Delete: []timeline.EventKey{key("e1").Key}})
	}
	reset := func() error { return d.ResetAnswers(ctx, org) }
	cases := []struct {
		table, op string
		call      func() error
	}{
		{"sc_attr_answers", "INSERT", putNew},
		{"sc_attr_link_values", "INSERT", putNew},
		{"sc_attr_links", "INSERT", putNew},
		{"sc_attr_links", "DELETE", del},
		{"sc_attr_answers", "DELETE", del},
		{"sc_attr_meta", "UPDATE", func() error {
			return d.PutAnswers(ctx, org, store.AnswerWrite{Meta: &store.AttrMeta{Mark: 2, Engine: "e", Config: "c"}})
		}},
		{"sc_attr_meta", "DELETE", reset},
		{"sc_attr_link_values", "DELETE", reset},
		{"sc_attr_reopens", "INSERT", func() error { return d.PutReopens(ctx, org, []store.Link{k1}) }},
	}
	for _, c := range cases {
		if _, err := owner.pool.Exec(ctx, `CREATE TRIGGER sc_test_fail BEFORE `+c.op+` ON `+c.table+` FOR EACH ROW EXECUTE FUNCTION sc_test_fail()`); err != nil {
			t.Fatal(err)
		}
		if err := c.call(); err == nil {
			t.Errorf("%s %s: write succeeded", c.op, c.table)
		}
		if _, err := owner.pool.Exec(ctx, `DROP TRIGGER sc_test_fail ON `+c.table); err != nil {
			t.Fatal(err)
		}
		m, ok, err := d.AttrMeta(ctx, org)
		if err != nil || !ok || m.Mark != 1 {
			t.Errorf("%s %s: meta after the failed write %+v %v %v", c.op, c.table, m, ok, err)
		}
		var got []string
		if err := d.AnswersByLink(ctx, org, k1, time.Time{}, func(k timeline.EventKey) error { got = append(got, k.EventID); return nil }); err != nil || len(got) != 1 {
			t.Errorf("%s %s: answers by link after the failed write %v %v", c.op, c.table, got, err)
		}
	}
	other := key("e9")
	other.Key.Org = orgB
	var ee *store.EventError
	if err := d.PutAnswers(ctx, org, store.AnswerWrite{Put: []store.StoredAnswer{{AnswerKey: other, Answer: []byte{1}}}}); !errors.As(err, &ee) || ee.EventID != "e9" {
		t.Errorf("answer of another org: %v", err)
	}
}
