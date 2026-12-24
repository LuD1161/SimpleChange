package store

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Dropped is a write record that produced no timeline row (docs/adr/0012):
// a failed call, a record without a readOnly flag, an AWS service event, or
// a call whose rule named no resource in this record. The store keeps one
// per event, so reading the same file twice counts it once, and a later
// rule set that makes rows from the event removes it. The Unexplained page
// shows them beside its headline, so a write that did not become a change
// is never only in telemetry.
type Dropped struct {
	EventSource string    `json:"event_source"`
	EventName   string    `json:"event_name"`
	Region      string    `json:"region,omitempty"`
	Reason      string    `json:"reason"`
	OccurredAt  time.Time `json:"occurred_at"`
}

// DroppedRecord is one stored Dropped with the event it belongs to and the
// rule set version that dropped it, as a snapshot line holds it.
type DroppedRecord struct {
	Key     timeline.EventKey `json:"key"`
	Version string            `json:"normalizer_version,omitempty"`
	Dropped
}

// DroppedSummary is what an org's stored dropped writes add up to.
type DroppedSummary struct {
	// Total is every dropped write stored for the org.
	Total int `json:"total"`
	// Reasons counts them by reason.
	Reasons map[string]int `json:"reasons"`
	// Calls are the most frequent calls, most first (then by source and
	// name), at most the number asked for.
	Calls []DroppedCall `json:"calls"`
	// CallNames is how many distinct calls there are, of which Calls is
	// the top.
	CallNames int `json:"call_names"`
	// Since and Until bound the calls' event times; nil with no dropped
	// writes.
	Since *time.Time `json:"since"`
	Until *time.Time `json:"until"`
}

// DroppedCall is one call's count of dropped writes.
type DroppedCall struct {
	EventSource string `json:"event_source"`
	EventName   string `json:"event_name"`
	Count       int    `json:"count"`
}

// SummarizeDropped adds up dropped writes, keeping the top calls. Both
// backends use it on what they read, so they rank ties the same way.
func SummarizeDropped(ds []Dropped, top int) DroppedSummary {
	s := DroppedSummary{Reasons: map[string]int{}, Calls: []DroppedCall{}}
	calls := map[[2]string]int{}
	for i := range ds {
		d := &ds[i]
		s.Total++
		s.Reasons[d.Reason]++
		calls[[2]string{d.EventSource, d.EventName}]++
		t := d.OccurredAt.UTC()
		if s.Since == nil || t.Before(*s.Since) {
			s.Since = &t
		}
		if s.Until == nil || t.After(*s.Until) {
			u := t
			s.Until = &u
		}
	}
	return finishSummary(s, calls, top)
}

func finishSummary(s DroppedSummary, calls map[[2]string]int, top int) DroppedSummary {
	s.CallNames = len(calls)
	for k, n := range calls {
		s.Calls = append(s.Calls, DroppedCall{EventSource: k[0], EventName: k[1], Count: n})
	}
	SortDroppedCalls(s.Calls)
	if top >= 0 && len(s.Calls) > top {
		s.Calls = s.Calls[:top]
	}
	return s
}

// SortDroppedCalls orders calls most first, then by source and name.
func SortDroppedCalls(c []DroppedCall) {
	slices.SortFunc(c, func(a, b DroppedCall) int {
		if a.Count != b.Count {
			return cmp.Compare(b.Count, a.Count)
		}
		if x := cmp.Compare(a.EventSource, b.EventSource); x != 0 {
			return x
		}
		return cmp.Compare(a.EventName, b.EventName)
	})
}

// DroppedWrites implements Store.
func (m *Memory) DroppedWrites(_ context.Context, org string, top int) (DroppedSummary, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ds := make([]Dropped, 0, len(m.dropped[org]))
	for _, r := range m.dropped[org] {
		ds = append(ds, r.Dropped)
	}
	return SummarizeDropped(ds, top), nil
}

// droppedVersion returns the version of event k's stored dropped write, if
// it has one; the caller holds m.mu.
func (m *Memory) droppedVersion(k timeline.EventKey) (string, bool) {
	r, ok := m.dropped[k.Org][k]
	return r.Version, ok
}

// setDroppedLocked stores, or with d nil removes, event k's dropped write.
// It reports whether anything changed; the caller holds m.mu.
func (m *Memory) setDroppedLocked(k timeline.EventKey, version string, d *Dropped) bool {
	old, had := m.dropped[k.Org][k]
	if d == nil {
		if !had {
			return false
		}
		delete(m.dropped[k.Org], k)
		if len(m.dropped[k.Org]) == 0 {
			delete(m.dropped, k.Org)
		}
		return true
	}
	rec := DroppedRecord{Key: k, Version: version, Dropped: *d}
	rec.OccurredAt = rec.OccurredAt.UTC()
	if had && old == rec {
		return false
	}
	if m.dropped[k.Org] == nil {
		m.dropped[k.Org] = map[timeline.EventKey]DroppedRecord{}
	}
	m.dropped[k.Org][k] = rec
	return true
}
