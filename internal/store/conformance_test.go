package store_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Memory passes the shared store suite that the Postgres store runs too.
func TestMemoryConformance(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store { return store.NewMemory() }, storetest.Options{})
}

// jsonlStore is the JSONL store as the CLI uses it: writes go to a Memory,
// and every read first saves it as a snapshot and loads that back, so a
// field the snapshot drops or rewrites shows up as a wrong answer in the
// shared suite.
type jsonlStore struct{ *store.Memory }

func (s jsonlStore) reloaded(t interface{ Fatal(...any) }) *store.Memory {
	var buf bytes.Buffer
	if err := s.Save(&buf); err != nil {
		t.Fatal(err)
	}
	m := store.NewMemory()
	if err := m.Load(&buf); err != nil {
		t.Fatal(err)
	}
	return m
}

// TestJSONLConformance runs the shared suite with every read going through
// a snapshot round trip. Each read reloads the whole snapshot, so the bulk
// test is trimmed and the reader/writer races, which Memory's own run
// covers, are skipped.
func TestJSONLConformance(t *testing.T) {
	storetest.Run(t, func(t *testing.T) store.Store { return jsonlReads{jsonlStore{store.NewMemory()}, t} }, storetest.Options{Bulk: 200, NoConcurrency: true})
}

// jsonlReads answers every read from the reloaded snapshot.
type jsonlReads struct {
	jsonlStore
	t *testing.T
}

func (s jsonlReads) SessionsByKey(ctx context.Context, org, key string, from, to time.Time) ([]timeline.Session, error) {
	return s.reloaded(s.t).SessionsByKey(ctx, org, key, from, to)
}

func (s jsonlReads) SessionsByARN(ctx context.Context, org, arn string, from, to time.Time) ([]timeline.Session, error) {
	return s.reloaded(s.t).SessionsByARN(ctx, org, arn, from, to)
}

func (s jsonlReads) SessionRoles(ctx context.Context, org, kind string) ([]store.SessionRole, error) {
	return s.reloaded(s.t).SessionRoles(ctx, org, kind)
}

func (s jsonlReads) EntityRows(ctx context.Context, org, subject string) ([]timeline.Row, error) {
	return s.reloaded(s.t).EntityRows(ctx, org, subject)
}

func (s jsonlReads) Subjects(ctx context.Context, org string) ([]string, error) {
	return s.reloaded(s.t).Subjects(ctx, org)
}

func (s jsonlReads) Coverage(ctx context.Context, org string) ([]timeline.Interval, error) {
	return s.reloaded(s.t).Coverage(ctx, org)
}

func (s jsonlReads) DroppedWrites(ctx context.Context, org string, top int) (store.DroppedSummary, error) {
	return s.reloaded(s.t).DroppedWrites(ctx, org, top)
}

func (s jsonlReads) RawRecords(ctx context.Context, org, eventID string) ([]store.RawRecord, error) {
	return s.reloaded(s.t).RawRecords(ctx, org, eventID)
}
