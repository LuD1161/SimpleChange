package sqlitestore

import (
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
	d := migrated(t, nil)
	key := func(id string) store.AnswerKey {
		return store.AnswerKey{
			Key:        timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: id},
			OccurredAt: time.Date(2026, 10, 25, 0, 0, 1, 0, time.UTC),
		}
	}
	k1 := store.Link{Kind: store.LinkAccessKey, Value: "ASIAEXAMPLE1"}
	meta := &store.AttrMeta{Mark: 1, Engine: "e", Config: "c"}
	if err := d.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{{AnswerKey: key("e1"), Answer: []byte{1}, Links: []store.Link{k1}}}, Meta: meta}); err != nil {
		t.Fatal(err)
	}
	fresh := store.Link{Kind: store.LinkRole, Value: "111111111111/new"}
	putNew := func() error {
		return d.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{{AnswerKey: key("e2"), Answer: []byte{2}, Links: []store.Link{fresh}}}})
	}
	cases := []struct {
		table, op string
		call      func() error
	}{
		{"sc_attr_answers", "INSERT", putNew},
		{"sc_attr_link_values", "INSERT", putNew},
		{"sc_attr_links", "INSERT", putNew},
		{"sc_attr_links", "DELETE", func() error {
			return d.PutAnswers(ctx, "o", store.AnswerWrite{Delete: []timeline.EventKey{key("e1").Key}})
		}},
		{"sc_attr_answers", "DELETE", func() error {
			return d.PutAnswers(ctx, "o", store.AnswerWrite{Delete: []timeline.EventKey{key("e1").Key}})
		}},
		{"sc_attr_meta", "UPDATE", func() error {
			return d.PutAnswers(ctx, "o", store.AnswerWrite{Meta: &store.AttrMeta{Mark: 2, Engine: "e", Config: "c"}})
		}},
		{"sc_attr_meta", "DELETE", func() error { return d.ResetAnswers(ctx, "o") }},
		{"sc_attr_link_values", "DELETE", func() error { return d.ResetAnswers(ctx, "o") }},
		{"sc_attr_reopens", "INSERT", func() error { return d.PutReopens(ctx, "o", []store.Link{k1}) }},
	}
	for _, c := range cases {
		trig := "fail_" + c.table + "_" + c.op
		if _, err := d.db.ExecContext(ctx, `CREATE TRIGGER `+trig+` BEFORE `+c.op+` ON `+c.table+` BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
			t.Fatal(err)
		}
		if err := c.call(); err == nil {
			t.Errorf("%s %s: write succeeded", c.op, c.table)
		}
		if _, err := d.db.ExecContext(ctx, `DROP TRIGGER `+trig); err != nil {
			t.Fatal(err)
		}
		m, ok, err := d.AttrMeta(ctx, "o")
		if err != nil || !ok || m.Mark != 1 {
			t.Errorf("%s %s: meta after the failed write %+v %v %v", c.op, c.table, m, ok, err)
		}
		if got := linkedAnswers(t, d, k1); len(got) != 1 || got[0].EventID != "e1" {
			t.Errorf("%s %s: answers by link after the failed write %v", c.op, c.table, got)
		}
		if got := linkedAnswers(t, d, fresh); len(got) != 0 {
			t.Errorf("%s %s: a failed write stored %v", c.op, c.table, got)
		}
	}
	// An answer of another org is refused, naming its event.
	other := key("e9")
	other.Key.Org = "other"
	var ee *store.EventError
	if err := d.PutAnswers(ctx, "o", store.AnswerWrite{Put: []store.StoredAnswer{{AnswerKey: other, Answer: []byte{1}}}}); !errors.As(err, &ee) || ee.EventID != "e9" {
		t.Errorf("answer of another org: %v", err)
	}
	// Writing no deletion record writes nothing and takes no number.
	before, _ := d.TopSeq(ctx, "o")
	if err := d.PutReopens(ctx, "o", nil); err != nil {
		t.Fatal(err)
	}
	if after, _ := d.TopSeq(ctx, "o"); after != before {
		t.Errorf("empty PutReopens moved the sequence %d -> %d", before, after)
	}
}
