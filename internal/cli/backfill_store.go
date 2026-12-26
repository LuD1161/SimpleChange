package cli

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/ingest"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/source"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// backfillStore is backfill's store-mode writer: it normalizes each page of raw
// CloudTrail records and writes them with the stream's cursor in one database
// transaction (store.Cursors.ReplaceEventsCursor), so a page's rows and the read
// position it reached commit together. Coverage is claimed from the records'
// eventTime spans, as file ingest does, once the run completes.
//
// Regions run concurrently, so Page and the normalizer are called from several
// goroutines at once; the normalizer holds no mutable state, and the span map
// is guarded. Writes for one organisation serialize at the store's write lock
// (Postgres: the per-org advisory lock; SQLite: the database's one writer).
type backfillStore struct {
	source.Batches
	db   dbStore
	norm *normalize.Normalizer
	org  string
	now  func() time.Time
	tel  *telemetry.Store

	mu    sync.Mutex
	spans map[timeline.Stream][2]time.Time
}

func newBackfillStore(db dbStore, norm *normalize.Normalizer, org string, now func() time.Time, tel *telemetry.Store) *backfillStore {
	return &backfillStore{db: db, norm: norm, org: org, now: now, tel: tel, spans: map[timeline.Stream][2]time.Time{}}
}

// Resume returns scope's saved cursor text: the position the source saved
// with its last committed batch ("" for none). Its shape is the source's:
// an awsingest.LookupPosition for a LookupEvents stream, an
// awsingest.TrailPosition for a trail stream (scope class "trail").
func (s *backfillStore) Resume(ctx context.Context, scope string) (string, error) {
	cur, ok, err := s.db.GetCursor(ctx, s.org, timeline.SourceCloudTrail, scope)
	if err != nil || !ok {
		return "", err
	}
	return cur.Cursor, nil
}

// Batch normalizes one batch's records (a LookupEvents page, a trail log
// file) and writes them with the stream's new position in one transaction.
func (s *backfillStore) Batch(ctx context.Context, b source.Batch) error {
	return s.write(ctx, b.Scope, b.Ref, b.Records, b.Position)
}

// write normalizes raw, read from src, and commits it with scope's cursor
// text pos in one transaction.
func (s *backfillStore) write(ctx context.Context, scope, src string, raw [][]byte, pos string) error {
	batch := s.normalizePage(src, raw)
	cur := store.Cursor{OrgID: s.org, Source: timeline.SourceCloudTrail, Scope: scope, Cursor: pos, UpdatedAt: s.now()}
	start := time.Now()
	if _, err := s.db.ReplaceEventsCursor(ctx, batch, cur); err != nil {
		return fmt.Errorf("backfill: %w", err)
	}
	if s.tel != nil {
		var rows int
		for i := range batch {
			rows += len(batch[i].Rows)
		}
		s.tel.Batch(rows, time.Since(start))
	}
	return nil
}

// normalizePage turns a page's raw records into store batch entries, exactly as
// the file-ingest path does (normalize, keep changes and session-bearing
// records), and records each record's stream span for the coverage claim. A
// record that will not parse is skipped: everything here came straight from
// CloudTrail, so a parse failure is a surprise, not the normal path, and must
// not abort a long backfill.
//
// Each row's raw_ref is src and the record's 1-based position in raw
// (s3://bucket/key#3, lookupevents:<scope>#3).
func (s *backfillStore) normalizePage(src string, raw [][]byte) []store.EventBatch {
	now := s.now()
	batch := make([]store.EventBatch, 0, len(raw))
	for i, b := range raw {
		rec, err := cloudtrail.Parse(b)
		if err != nil {
			continue
		}
		s.observe(rec)
		rows, res := s.norm.Normalize(rec, fmt.Sprintf("%s#%d", src, i+1), now)
		b, ok := ingest.EventOf(s.norm, rec, res, rows)
		if !ok {
			continue
		}
		if b.Dropped != nil {
			s.norm.Tel.EventsDropped.Add(1)
		}
		batch = append(batch, b)
	}
	return batch
}

// observe folds a record's eventTime into its stream's span, keyed by the
// record's own (account, region, event class) as file ingest keys coverage.
func (s *backfillStore) observe(rec *cloudtrail.Record) {
	t := rec.EventTime.UTC()
	st := timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: rec.RecipientAccountID, Region: rec.AWSRegion, EventClass: rec.EventClass()}
	s.mu.Lock()
	defer s.mu.Unlock()
	sp, ok := s.spans[st]
	if !ok || t.Before(sp[0]) {
		sp[0] = t
	}
	if !ok || t.After(sp[1]) {
		sp[1] = t
	}
	s.spans[st] = sp
}

// ClaimCoverage records, for every stream seen, a backfilled interval over its
// earliest-to-latest eventTime, as a file ingest of the same records would.
// Call once, after the run completes; an interrupted run claims nothing and a
// later run that finishes the streams claims it.
func (s *backfillStore) ClaimCoverage(ctx context.Context) error {
	s.mu.Lock()
	streams := make([]timeline.Stream, 0, len(s.spans))
	for st := range s.spans {
		streams = append(streams, st)
	}
	spans := make(map[timeline.Stream][2]time.Time, len(s.spans))
	for st, sp := range s.spans {
		spans[st] = sp
	}
	s.mu.Unlock()
	// A fixed order keeps the coverage rows (and their generation bumps) the
	// same on every run.
	slices.SortFunc(streams, func(a, b timeline.Stream) int {
		return cmp.Or(cmp.Compare(a.Tenant, b.Tenant), cmp.Compare(a.Region, b.Region), cmp.Compare(a.EventClass, b.EventClass))
	})
	for _, st := range streams {
		sp := spans[st]
		iv := timeline.Interval{Stream: st, From: sp[0], To: sp[1], Status: timeline.CoverageBackfilled, Reason: "backfill store mode"}
		if err := s.db.AddCoverage(ctx, s.org, iv); err != nil {
			return fmt.Errorf("backfill: coverage: %w", err)
		}
	}
	return nil
}
