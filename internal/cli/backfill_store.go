package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/LuD1161/SimpleChange/internal/awsingest"
	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// backfillCursor is the value saved per stream in store mode (ADR-0008). Oldest
// is the earliest eventTime committed for the stream, where a rerun walks back
// from; Done marks the stream read to the window start, so a rerun skips it.
// It is opaque to the store, which keeps it as the cursor's text.
//
// A stream read from a trail's S3 files (scope class "trail") saves an
// awsingest.TrailPosition instead: the oldest and newest file keys committed,
// and whether the backward walk finished.
type backfillCursor struct {
	Oldest time.Time `json:"oldest"`
	Done   bool      `json:"done"`
}

// backfillStore is backfill's store-mode writer: it normalizes each page of raw
// CloudTrail records and writes them with the stream's cursor in one Postgres
// transaction (pgstore.ReplaceEventsCursor), so a page's rows and the read
// position it reached commit together. Coverage is claimed from the records'
// eventTime spans, as file ingest does, once the run completes.
//
// Regions run concurrently, so Page and the normalizer are called from several
// goroutines at once; the normalizer holds no mutable state, and the span map
// is guarded. Writes for one organisation serialize at the store's per-org
// advisory lock.
type backfillStore struct {
	db   *pgstore.DB
	norm *normalize.Normalizer
	org  string
	now  func() time.Time
	tel  *telemetry.Store

	mu    sync.Mutex
	spans map[timeline.Stream][2]time.Time
}

func newBackfillStore(db *pgstore.DB, norm *normalize.Normalizer, org string, now func() time.Time, tel *telemetry.Store) *backfillStore {
	return &backfillStore{db: db, norm: norm, org: org, now: now, tel: tel, spans: map[timeline.Stream][2]time.Time{}}
}

// Resume reports where scope stopped on an earlier run, decoded from its saved
// cursor. No saved cursor means start from the window end.
func (s *backfillStore) Resume(ctx context.Context, scope string) (time.Time, bool, error) {
	cur, ok, err := s.db.GetCursor(ctx, s.org, timeline.SourceCloudTrail, scope)
	if err != nil || !ok {
		return time.Time{}, false, err
	}
	var bc backfillCursor
	if err := json.Unmarshal([]byte(cur.Cursor), &bc); err != nil {
		return time.Time{}, false, fmt.Errorf("backfill: cursor %s: %w", scope, err)
	}
	return bc.Oldest, bc.Done, nil
}

// ResumeKey reports how far a trail stream was read on earlier runs.
func (s *backfillStore) ResumeKey(ctx context.Context, scope string) (awsingest.TrailPosition, error) {
	var pos awsingest.TrailPosition
	cur, ok, err := s.db.GetCursor(ctx, s.org, timeline.SourceCloudTrail, scope)
	if err != nil || !ok {
		return pos, err
	}
	if err := json.Unmarshal([]byte(cur.Cursor), &pos); err != nil {
		return pos, fmt.Errorf("backfill: cursor %s: %w", scope, err)
	}
	return pos, nil
}

// Object normalizes one log file's records and writes them with the trail
// stream's new read position in one transaction.
func (s *backfillStore) Object(ctx context.Context, scope string, raw [][]byte, pos awsingest.TrailPosition) error {
	return s.write(ctx, scope, raw, pos)
}

// Page normalizes the page's records and writes them with the stream's new
// cursor in one transaction.
func (s *backfillStore) Page(ctx context.Context, scope string, raw [][]byte, oldest time.Time, done bool) error {
	return s.write(ctx, scope, raw, backfillCursor{Oldest: oldest.UTC(), Done: done})
}

// write normalizes raw and commits it with scope's cursor c (saved as its
// JSON) in one transaction.
func (s *backfillStore) write(ctx context.Context, scope string, raw [][]byte, c any) error {
	batch := s.normalizePage(raw)
	val, err := json.Marshal(c)
	if err != nil {
		return err
	}
	cur := pgstore.Cursor{OrgID: s.org, Source: timeline.SourceCloudTrail, Scope: scope, Cursor: string(val), UpdatedAt: s.now()}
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
func (s *backfillStore) normalizePage(raw [][]byte) []store.EventBatch {
	now := s.now()
	batch := make([]store.EventBatch, 0, len(raw))
	for i, b := range raw {
		rec, err := cloudtrail.Parse(b)
		if err != nil {
			continue
		}
		s.observe(rec)
		rows, res := s.norm.Normalize(rec, fmt.Sprintf("backfill#%d", i), now)
		var sessions []timeline.Session
		if sess, ok := normalize.SessionOf(rec); ok {
			sessions = []timeline.Session{sess}
		}
		if res != normalize.Change && sessions == nil {
			continue
		}
		k := timeline.EventKey{Org: s.org, Source: timeline.SourceCloudTrail, Tenant: rec.RecipientAccountID, EventID: rec.EventID}
		batch = append(batch, store.EventBatch{Key: k, Version: s.norm.Rules.NormalizerVersion, Rows: rows,
			SessionsOnly: res != normalize.Change, Sessions: sessions})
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
