package store

import (
	"cmp"
	"context"
	"slices"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// ExportCounts says what Export handed over.
type ExportCounts struct {
	Events   int // events with rows
	Rows     int
	Raw      int // raw records, each beside its event's rows
	Dropped  int // dropped writes (events without rows)
	Sessions int
	Coverage int // coverage intervals
	// DroppedSkipped counts dropped writes of events that also have rows.
	// A snapshot written by Save never holds one (rows clear an event's
	// dropped write); one in a hand-edited file is left out, because a
	// dropped-write entry would remove the event's rows.
	DroppedSkipped int
}

// Export hands the store's contents to emit as write batches, in the form
// ReplaceEvents takes, so another store can be filled with exactly what this
// one holds (`simple-change db import`). For each org, in order: its
// sessions, its events' rows with their raw records, its dropped writes,
// and last its coverage, so an import that stops part-way claims no
// coverage for rows it did not write. Each batch holds at most size
// entries; a sessions-only entry holds at most size sessions. The store is
// read-locked while Export runs.
func (m *Memory) Export(ctx context.Context, size int, emit func([]EventBatch) error, coverage func(org string, iv timeline.Interval) error) (ExportCounts, error) {
	if size < 1 {
		size = 1
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	var n ExportCounts
	orgSet := map[string]bool{}
	for o := range m.sessions {
		orgSet[o] = true
	}
	for k := range m.byEvent {
		orgSet[k.Org] = true
	}
	for o := range m.dropped {
		orgSet[o] = true
	}
	for o := range m.coverage {
		orgSet[o] = true
	}
	orgs := make([]string, 0, len(orgSet))
	for o := range orgSet {
		orgs = append(orgs, o)
	}
	slices.Sort(orgs)
	byOrg := map[string][]timeline.EventKey{}
	for k := range m.byEvent {
		byOrg[k.Org] = append(byOrg[k.Org], k)
	}
	batch := make([]EventBatch, 0, size)
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		err := emit(batch)
		batch = make([]EventBatch, 0, size)
		return err
	}
	add := func(b EventBatch) error {
		batch = append(batch, b)
		if len(batch) >= size {
			return flush()
		}
		return nil
	}
	for _, org := range orgs {
		sessions := m.sessions[org].sortedLocked()
		for i := 0; i < len(sessions); i += size {
			chunk := sessions[i:min(i+size, len(sessions))]
			ss := make([]timeline.Session, len(chunk))
			for j, sp := range chunk {
				ss[j] = *sp
			}
			first := ss[0]
			key := timeline.EventKey{Org: org, Source: timeline.SourceCloudTrail, Tenant: first.Tenant, EventID: first.EventID}
			if err := add(EventBatch{Key: key, SessionsOnly: true, Sessions: ss}); err != nil {
				return n, err
			}
			n.Sessions += len(ss)
		}
		keys := byOrg[org]
		slices.SortFunc(keys, compareEventKeys)
		for _, k := range keys {
			rows := make([]timeline.Row, 0, len(m.byEvent[k]))
			for _, rk := range m.byEvent[k] {
				if r, ok := m.rows[rk]; ok {
					rows = append(rows, r)
				}
			}
			if len(rows) == 0 {
				continue
			}
			slices.SortFunc(rows, func(a, b timeline.Row) int { return cmp.Compare(a.Subject, b.Subject) })
			b := EventBatch{Key: k, Version: sharedVersion(rows), Rows: rows}
			if r, ok := m.raw[org][k]; ok {
				rc := r
				b.Raw = &rc
				n.Raw++
			}
			if err := add(b); err != nil {
				return n, err
			}
			n.Events++
			n.Rows += len(rows)
		}
		drops := make([]DroppedRecord, 0, len(m.dropped[org]))
		for k, r := range m.dropped[org] {
			if len(m.byEvent[k]) > 0 {
				n.DroppedSkipped++
				continue
			}
			drops = append(drops, r)
		}
		slices.SortFunc(drops, func(a, b DroppedRecord) int { return compareEventKeys(a.Key, b.Key) })
		for i := range drops {
			d := drops[i].Dropped
			if err := add(EventBatch{Key: drops[i].Key, Version: drops[i].Version, Dropped: &d}); err != nil {
				return n, err
			}
			n.Dropped++
		}
	}
	if err := flush(); err != nil {
		return n, err
	}
	for _, org := range orgs {
		for _, iv := range m.coverage[org] {
			if err := ctx.Err(); err != nil {
				return n, err
			}
			if err := coverage(org, iv); err != nil {
				return n, err
			}
			n.Coverage++
		}
	}
	return n, nil
}

// sharedVersion is the rule set version every row of an event carries, or
// "" when they differ (ValidateRows then checks no version).
func sharedVersion(rows []timeline.Row) string {
	v := rows[0].NormalizerVersion
	for i := range rows[1:] {
		if rows[i+1].NormalizerVersion != v {
			return ""
		}
	}
	return v
}

func compareEventKeys(a, b timeline.EventKey) int {
	return cmp.Or(cmp.Compare(a.Org, b.Org), cmp.Compare(a.Tenant, b.Tenant), cmp.Compare(a.Source, b.Source), cmp.Compare(a.EventID, b.EventID))
}
