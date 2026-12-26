package store

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// EventPageRows is how many rows a database backend reads per page in
// EventRows: enough that a page costs one short query, small enough that
// a page is a few megabytes whatever the store's size.
const EventPageRows = 5000

// CompareEventOrder orders rows as Timeline.EventRows returns them:
// occurred_at, then source_event_id, source_tenant, source and subject,
// strings compared bytewise. The rows of one event are adjacent, since
// every row of an event has the event's time.
func CompareEventOrder(a, b *timeline.Row) int {
	return cmp.Or(a.OccurredAt.Compare(b.OccurredAt), cmp.Compare(a.SourceEventID, b.SourceEventID),
		cmp.Compare(a.SourceTenant, b.SourceTenant), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Subject, b.Subject))
}

// SplitLastEvent splits a page that ends where the next page may go on:
// whole is every row before the page's last event, tail that event's rows,
// which the next page may continue.
func SplitLastEvent(page []timeline.Row) (whole, tail []timeline.Row) {
	if len(page) == 0 {
		return nil, nil
	}
	last := page[len(page)-1].EventKey()
	i := len(page)
	for i > 0 && page[i-1].EventKey() == last {
		i--
	}
	return page[:i], page[i:]
}

// PagedEventRows implements Timeline.EventRows over a backend that reads
// pages of at most EventPageRows rows in event order, each after the
// last row of the previous one (nil: from the start). Pages are read with
// no cursor held while fn runs, and an event that a page boundary splits
// is held back and handed to fn whole with the next page.
func PagedEventRows(ctx context.Context, page func(ctx context.Context, after *timeline.Row) ([]timeline.Row, error),
	fn func(rows []timeline.Row) error) error {
	var carry []timeline.Row
	var after *timeline.Row
	for {
		rows, err := page(ctx, after)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			if len(carry) > 0 {
				return fn(carry)
			}
			return nil
		}
		last := rows[len(rows)-1]
		after = &last
		all := slices.Concat(carry, rows)
		if len(rows) < EventPageRows {
			return fn(all)
		}
		whole, tail := SplitLastEvent(all)
		if len(whole) > 0 {
			if err := fn(whole); err != nil {
				return err
			}
		}
		carry = slices.Clone(tail)
	}
}

// EventRows implements Store: the org's row keys are sorted once, in
// memory, and the rows handed to fn a page at a time.
func (m *Memory) EventRows(_ context.Context, org string, fn func(rows []timeline.Row) error) error {
	type at struct {
		t time.Time
		k timeline.Key
	}
	m.mu.RLock()
	keys := make([]at, 0, len(m.rows))
	for k, r := range m.rows {
		if k.Org == org {
			keys = append(keys, at{r.OccurredAt, k})
		}
	}
	m.mu.RUnlock()
	slices.SortFunc(keys, func(a, b at) int {
		return cmp.Or(a.t.Compare(b.t), cmp.Compare(a.k.EventID, b.k.EventID),
			cmp.Compare(a.k.Tenant, b.k.Tenant), cmp.Compare(a.k.Source, b.k.Source), cmp.Compare(a.k.Subject, b.k.Subject))
	})
	page := make([]timeline.Row, 0, EventPageRows)
	for i := 0; i < len(keys); {
		page = page[:0]
		m.mu.RLock()
		for ; i < len(keys) && (len(page) < EventPageRows || keys[i].k.EventKey == page[len(page)-1].EventKey()); i++ {
			if r, ok := m.rows[keys[i].k]; ok {
				page = append(page, r)
			}
		}
		m.mu.RUnlock()
		if len(page) == 0 {
			continue
		}
		if err := fn(page); err != nil {
			return err
		}
	}
	return nil
}
