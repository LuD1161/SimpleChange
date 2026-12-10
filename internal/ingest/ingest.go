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
	opt Options
	tel *telemetry.Ingest
	bad int
	// older counts events skipped because a newer rule set wrote them.
	older int
	// spans holds, for the input being read, each stream's earliest and
	// latest eventTime. Coverage is claimed per input and per stream from
	// these, never across inputs: an October file and a December file say
	// nothing about November.
	spans map[timeline.Stream][2]time.Time
	// windowed collects every stream seen when the caller gave the window.
	windowed map[timeline.Stream]bool
}

// New starts a run.
func New(opt Options) *Run {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.New(slog.DiscardHandler)
	}
	return &Run{opt: opt, tel: opt.Normalizer.Tel, spans: map[timeline.Stream][2]time.Time{}, windowed: map[timeline.Stream]bool{}}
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

// JSONL ingests JSON lines as one input. ref names the input in raw_ref.
func (r *Run) JSONL(ctx context.Context, rd io.Reader, ref string) error {
	err := cloudtrail.ReadJSONL(rd, func(it cloudtrail.Item) error { return r.item(ctx, it, ref+"#L") })
	return r.endInput(ctx, err)
}

// Document ingests one JSON document as one input.
func (r *Run) Document(ctx context.Context, rd io.Reader, ref string) error {
	err := cloudtrail.ReadDocument(rd, func(it cloudtrail.Item) error { return r.item(ctx, it, ref+"#") })
	return r.endInput(ctx, err)
}

// endInput claims coverage for the input just read. An input that failed
// part-way claims nothing: what it would have held is unknown.
func (r *Run) endInput(ctx context.Context, readErr error) error {
	spans := r.spans
	r.spans = map[timeline.Stream][2]time.Time{}
	if readErr != nil {
		return readErr
	}
	if r.windowGiven() {
		for s := range spans {
			r.windowed[s] = true
		}
		return nil
	}
	for s, sp := range spans {
		if err := r.claim(ctx, s, sp[0], sp[1]); err != nil {
			return err
		}
	}
	return nil
}

func (r *Run) windowGiven() bool { return !r.opt.WindowFrom.IsZero() && !r.opt.WindowTo.IsZero() }

func (r *Run) claim(ctx context.Context, s timeline.Stream, from, to time.Time) error {
	iv := timeline.Interval{Stream: s, From: from, To: to, Status: timeline.CoverageBackfilled,
		Reason: "file ingest (" + string(r.opt.Normalizer.Mode) + ")"}
	if err := r.opt.Store.AddCoverage(ctx, r.opt.Normalizer.Org, iv); err != nil {
		return fmt.Errorf("ingest: coverage: %w", err)
	}
	return nil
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
	got, err := r.opt.Store.ReplaceEvent(ctx, k, n.Rules.NormalizerVersion, rows)
	if err != nil {
		return fmt.Errorf("ingest: event %s: %w", rec.EventID, err)
	}
	if got.SkippedOlder > 0 {
		if r.older++; r.older <= maxLoggedBad {
			r.opt.Log.Warn("event left as stored: a newer rule set wrote it", "event_id", rec.EventID, "this_version", n.Rules.NormalizerVersion)
		}
	}
	if tel != nil {
		tel.EventsSkippedOlderRules.Add(uint64(got.SkippedOlder))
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
	s := timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: rec.RecipientAccountID, Region: rec.AWSRegion, EventClass: rec.EventClass()}
	sp, ok := r.spans[s]
	if !ok || t.Before(sp[0]) {
		sp[0] = t
	}
	if !ok || t.After(sp[1]) {
		sp[1] = t
	}
	r.spans[s] = sp
}

// Finish completes the run. When the caller gave the window the inputs
// cover (--window-from, --window-to), every stream seen is claimed over that
// window; otherwise each input already claimed its own streams' spans.
func (r *Run) Finish(ctx context.Context) error {
	if !r.windowGiven() {
		return nil
	}
	for s := range r.windowed {
		if err := r.claim(ctx, s, r.opt.WindowFrom, r.opt.WindowTo); err != nil {
			return err
		}
	}
	return nil
}
