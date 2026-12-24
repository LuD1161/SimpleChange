package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// RawRecord is the redacted copy of the source record an event's rows came
// from (rules.Set.RawRecord), kept so a reader can see what the source
// logged. One is kept per event that has stored rows, never for a dropped
// write, a session-only record or an ignored call, and it goes when the
// event's last row goes (re-normalize, retention).
type RawRecord struct {
	Key        timeline.EventKey `json:"key"`
	OccurredAt time.Time         `json:"occurred_at"`
	// RawRef says where the record was read: a file and line (file#L12),
	// stdin#L3, an S3 object and position (s3://bucket/key#3), or a
	// LookupEvents page (lookupevents:<scope>#3).
	RawRef string `json:"raw_ref,omitempty"`
	// Record is the redacted JSON. Secrets were replaced before it reached
	// the store; the store never sees them.
	Record json.RawMessage `json:"record"`
	// Bytes is the redacted record's size before any truncation.
	Bytes int `json:"bytes"`
	// Truncated marks a record that kept only its small top-level fields.
	Truncated bool `json:"truncated,omitempty"`
}

// sameRaw reports whether two copies hold the same record. Where it was
// read (RawRef) and when are not part of it: a re-delivery of the same
// record keeps the copy first stored.
func sameRaw(a, b *RawRecord) bool {
	return a.Key == b.Key && a.Truncated == b.Truncated && a.Bytes == b.Bytes && bytes.Equal(a.Record, b.Record)
}

func validateRaw(b *EventBatch) error {
	r := b.Raw
	if r == nil {
		return nil
	}
	if b.SessionsOnly || b.Dropped != nil || len(b.Rows) == 0 {
		return errors.New("store: a raw record is kept only with the event's rows")
	}
	if len(r.Record) == 0 || !json.Valid(r.Record) {
		return errors.New("store: a raw record must be JSON")
	}
	return nil
}

// RawRecords implements Store.
func (m *Memory) RawRecords(_ context.Context, org, eventID string) ([]RawRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []RawRecord
	for k, r := range m.raw[org] {
		if k.EventID == eventID {
			out = append(out, r)
		}
	}
	sortRaw(out)
	return out, nil
}

// sortRaw orders an event's raw records as both backends return them.
func sortRaw(rs []RawRecord) {
	slices.SortFunc(rs, func(a, b RawRecord) int {
		if c := strings.Compare(a.Key.Source, b.Key.Source); c != 0 {
			return c
		}
		return strings.Compare(a.Key.Tenant, b.Key.Tenant)
	})
}

// setRawLocked applies an entry's raw record after its rows: the event's
// copy goes when it has no rows left, and r (when given) is kept unless the
// same record is already stored. The caller holds m.mu.
func (m *Memory) setRawLocked(k timeline.EventKey, r *RawRecord) {
	if len(m.byEvent[k]) == 0 {
		m.deleteRawLocked(k)
		return
	}
	if r == nil {
		return
	}
	// The store keeps the batch's Record slice, as it keeps its rows: a
	// caller must not change it after the write.
	x := *r
	x.Key = k
	x.OccurredAt = x.OccurredAt.UTC()
	if old, ok := m.raw[k.Org][k]; ok && sameRaw(&old, &x) {
		return
	}
	if m.raw[k.Org] == nil {
		m.raw[k.Org] = map[timeline.EventKey]RawRecord{}
	}
	m.raw[k.Org][k] = x
}

func (m *Memory) deleteRawLocked(k timeline.EventKey) {
	if _, ok := m.raw[k.Org][k]; !ok {
		return
	}
	delete(m.raw[k.Org], k)
	if len(m.raw[k.Org]) == 0 {
		delete(m.raw, k.Org)
	}
}
