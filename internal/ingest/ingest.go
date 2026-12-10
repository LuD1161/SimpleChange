// Package ingest is the one write path of the timeline: read CloudTrail
// records, normalize them with the rule set, replace each event's rows in the
// store, and record which streams were covered. Backfill and live use it
// alike; only the recorded ingest_mode differs.
package ingest

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Options configures one run.
type Options struct {
	Normalizer *normalize.Normalizer
	Store      store.Store
	Now        func() time.Time // observed_at clock; time.Now when nil
	Log        *slog.Logger     // nil discards
	// WindowFrom and WindowTo, when set, are the span the input covers. When
	// zero, the span is taken from the earliest and latest eventTime read.
	WindowFrom, WindowTo time.Time
}

// maxLoggedBad bounds per-record warnings so a poisoned file cannot flood
// stderr; the counters still count every record.
const maxLoggedBad = 10

// Run is a stateful ingest over one or more inputs.
type Run struct {
	opt      Options
	tel      *telemetry.Ingest
	bad      int
	minT     time.Time
	maxT     time.Time
	classOf  map[[2]string]map[string]bool // (tenant, region) -> event classes seen
	sawEvent bool
}

// New starts a run.
func New(opt Options) *Run {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.New(slog.DiscardHandler)
	}
	return &Run{opt: opt, tel: opt.Normalizer.Tel, classOf: map[[2]string]map[string]bool{}}
}

// File ingests one file: .json is one JSON document, anything else is JSONL;
// a .gz suffix is decompressed first.
func (r *Run) File(ctx context.Context, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("ingest: %w", err)
	}
	defer func() { _ = f.Close() }()
	var rd io.Reader = f
	name := path
	if strings.HasSuffix(name, ".gz") {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("ingest: %s: %w", path, err)
		}
		defer func() { _ = gz.Close() }()
		rd, name = gz, strings.TrimSuffix(name, ".gz")
	}
	if strings.HasSuffix(name, ".json") {
		return r.Document(ctx, rd, path)
	}
	return r.JSONL(ctx, rd, path)
}

// JSONL ingests JSON lines. ref names the input in raw_ref.
func (r *Run) JSONL(ctx context.Context, rd io.Reader, ref string) error {
	return cloudtrail.ReadJSONL(rd, func(it cloudtrail.Item) error { return r.item(ctx, it, ref+"#L") })
}

// Document ingests one JSON document.
func (r *Run) Document(ctx context.Context, rd io.Reader, ref string) error {
	return cloudtrail.ReadDocument(rd, func(it cloudtrail.Item) error { return r.item(ctx, it, ref+"#") })
}

func (r *Run) item(ctx context.Context, it cloudtrail.Item, refPrefix string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tel := r.tel
	if tel != nil {
		tel.RecordsRead.Add(1)
	}
	switch it.Kind {
	case cloudtrail.KindNotRecord:
		if tel != nil {
			tel.RecordsNotCloudTrail.Add(1)
		}
		return nil
	case cloudtrail.KindMalformed:
		if tel != nil {
			tel.RecordsMalformed.Add(1)
		}
		if r.bad++; r.bad <= maxLoggedBad {
			r.opt.Log.Warn("skipping malformed record", "at", fmt.Sprintf("%s%d", refPrefix, it.Index), "err", it.Err)
		}
		return nil
	}
	rec := it.Record
	if tel != nil {
		tel.EventsRead.Add(1)
	}
	r.observe(rec)
	now := r.opt.Now()
	rows, res := r.opt.Normalizer.Normalize(rec, fmt.Sprintf("%s%d", refPrefix, it.Index), now)
	if res != normalize.Change {
		return nil
	}
	n := r.opt.Normalizer
	k := timeline.EventKey{Org: n.Org, Source: timeline.SourceCloudTrail, Tenant: rec.RecipientAccountID, EventID: rec.EventID}
	got, err := r.opt.Store.ReplaceEvent(ctx, k, rows)
	if err != nil {
		return fmt.Errorf("ingest: event %s: %w", rec.EventID, err)
	}
	if tel != nil {
		tel.RowsWritten.Add(uint64(got.Written))
		tel.RowsDeduplicated.Add(uint64(got.Deduplicated))
		tel.RowsReplaced.Add(uint64(got.Replaced))
		tel.RowsRemoved.Add(uint64(got.Removed))
		if got.Written > 0 {
			tel.RowStored(now)
		}
	}
	return nil
}

func (r *Run) observe(rec *cloudtrail.Record) {
	t := rec.EventTime.UTC()
	if !r.sawEvent || t.Before(r.minT) {
		r.minT = t
	}
	if !r.sawEvent || t.After(r.maxT) {
		r.maxT = t
	}
	r.sawEvent = true
	k := [2]string{rec.RecipientAccountID, rec.AWSRegion}
	if r.classOf[k] == nil {
		r.classOf[k] = map[string]bool{}
	}
	r.classOf[k][rec.EventClass()] = true
}

// Finish records coverage: for every (account, region, event class) the
// input held, one backfilled interval over the input's span. A file export
// of a trail is read whole, so the span is the same for every stream in it;
// a stream absent from the input is not claimed as covered.
func (r *Run) Finish(ctx context.Context) error {
	from, to := r.opt.WindowFrom, r.opt.WindowTo
	if from.IsZero() {
		from = r.minT
	}
	if to.IsZero() {
		to = r.maxT
	}
	if !r.sawEvent && (r.opt.WindowFrom.IsZero() || r.opt.WindowTo.IsZero()) {
		return nil
	}
	for k := range r.classOf {
		for class := range r.classOf[k] {
			iv := timeline.Interval{
				Stream: timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: k[0], Region: k[1], EventClass: class},
				From:   from, To: to, Status: timeline.CoverageBackfilled,
				Reason: "file ingest (" + string(r.opt.Normalizer.Mode) + ")",
			}
			if err := r.opt.Store.AddCoverage(ctx, r.opt.Normalizer.Org, iv); err != nil {
				return fmt.Errorf("ingest: coverage: %w", err)
			}
		}
	}
	return nil
}
