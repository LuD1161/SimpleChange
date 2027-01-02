// Package ingest is the one write path of the timeline: read CloudTrail
// records, normalize them with the rule set, replace each event's rows in the
// store, and record which streams were covered. Backfill and live use it
// alike; only the recorded ingest_mode differs.
package ingest

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"slices"
	"sync/atomic"
	"time"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/source"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
	"github.com/LuD1161/SimpleChange/internal/view"
)

// Options configures one run.
type Options struct {
	Normalizer *normalize.Normalizer
	Store      store.Store
	// Now is the observed_at clock; time.Now when nil. It is also read on
	// the goroutine that writes a batch, so it must be safe to call from two
	// goroutines (time.Now and a fixed test clock are).
	Now func() time.Time
	Log *slog.Logger // nil discards
	// WindowFrom and WindowTo, when set, are the span the input covers. When
	// zero, the span is taken from the earliest and latest eventTime read.
	WindowFrom, WindowTo time.Time
	// BatchSize is how many events go to the store in one ReplaceEvents
	// call (one transaction on a database); DefaultBatchSize when zero.
	BatchSize int
	// StoreTel counts the batches; nil turns it off.
	StoreTel *telemetry.Store
	// Workers is how many input files are parsed and normalized at once
	// (the CPU-heavy part of a backfill). The store is still written by a
	// single goroutine, in input order, so the stored result is identical at
	// any Workers: one input's events are written as its own batches, in the
	// order the inputs were given, exactly as a sequential run writes them.
	// Zero or one keeps the run sequential; it only applies to file inputs,
	// never to a stream (stdin) or a checkpointed read, which stay sequential.
	Workers int
	// SkipDamaged lets the run skip a damaged input (one that will not open,
	// will not decode, or whose CloudTrail stream is truncated or corrupt)
	// instead of stopping. Each skipped input is recorded (Run.Skipped) and
	// claims no coverage; a malformed record is still skipped per-record as
	// before, with the rest of its file read. A context cancellation and a
	// store error are never treated as damage and always stop the run.
	SkipDamaged bool
	// SessionMerge, when set, says the store stages the sessions it is
	// given (credentials an STS call issued) instead of writing them into
	// its session indexes, and moves the staged sessions into place when
	// called (sqlitestore: DB.SetSessionStaging, DB.MergeSessions). A
	// store whose session indexes are keyed on random values (access key,
	// session ARN) writes nearly one index page per session in every
	// transaction once those indexes outgrow its cache, so merging many
	// sessions at once writes far fewer pages (ADR-0021). The run merges
	// after every SessionBatch sessions it has written, and always before
	// it claims coverage, at a checkpoint, at Finish, and before a failed
	// input's error is returned when the input was damaged or could not be
	// read. A store error skips that last merge (nothing more is written
	// after a failed write); the sessions stay staged and the next process
	// that opens the store merges them. Merges have their own counters
	// (session_merges, session_merge_us_sum), not the store's batch ones.
	// Nil leaves sessions to the store, written with their batch.
	SessionMerge func(context.Context) error
	// SessionBatch is how many sessions the run writes between merges
	// (SessionMerge); at least one.
	SessionBatch int
}

// DefaultBatchSize is the events per store batch when Options leaves it
// zero: large enough that a database commits and checkpoints rarely, small
// enough that a batch holds only a few thousand events' rows in memory.
const DefaultBatchSize = 5000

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
	// latest eventTime, and times the seconds with an eventTime, by account.
	// Finish claims coverage from the inputs read (see joinInputs).
	spans map[timeline.Stream][2]time.Time
	times map[string]*seconds
	// inputs are the inputs read so far, for Finish.
	inputs []input
	// seen holds the seconds of every eventTime read, by account, for the
	// trail-stop evidence Finish records (recordTrailEvidence).
	seen map[string]*seconds
	// windowed collects every stream seen when the caller gave the window.
	windowed map[timeline.Stream]bool
	// cp is set while Stream reads with checkpoints.
	cp *checkpointer
	// pending holds the events read but not yet sent to the store, and
	// pendingRows their row count. They are sent when the batch is full,
	// and always before coverage is claimed or the store is read, so no
	// claim ever covers rows that are not stored.
	pending     []store.EventBatch
	pendingRows int
	// inflight is the batch being written while the next one is read
	// (flushAsync), nil when none is. At most one batch is in flight, so
	// batches still reach the store in read order, and it is waited for
	// before anything else touches the store.
	inflight *inflight
	// staged counts the sessions of the batches sent since the last
	// merge (Options.SessionMerge).
	staged int
	// par parses file inputs on several goroutines and writes their results,
	// in input order, through the single writer below; nil keeps the run
	// sequential (Workers <= 1, or no file input). Set up by New.
	par *parallel
	// filesDone counts inputs read to their end, for progress reporting. It
	// is off the hot path (one add per input) and read only by a progress
	// goroutine, so it never changes the numbers a run measures.
	filesDone atomic.Int64
	// ignoredNames is the ignore list in index order, so a parse worker's
	// per-file telemetry counts ignored calls under the same indexes as the
	// run's and the two merge cleanly (TrackIgnored).
	ignoredNames []string
	// readerSkip drops read-only records the rule set has no rule for before
	// the full parse; nil when there is no rule set to tell them apart.
	readerSkip cloudtrail.SkipFunc
	// skipped are the damaged inputs skipped under Options.SkipDamaged, in the
	// order the writer reached them. Only the writer goroutine appends to it
	// (sequential input, or the parallel writeLoop), so it needs no lock.
	skipped []SkippedInput
	// pipe times the read phase (telemetry.Pipeline); nil when telemetry is
	// off. started is when the run began, and storeWait the time the writing
	// goroutine (sequential reader or parallel writer) waited for the store;
	// only that goroutine touches it, and it is added to pipe once, at Finish.
	pipe      *telemetry.Pipeline
	started   time.Time
	storeWait time.Duration
}

// inflight is one ReplaceEvents call running beside the read.
type inflight struct {
	batch []store.EventBatch
	merge bool // a session merge (Options.SessionMerge), not a batch
	rows  int
	done  chan struct{}
	// Set by the writing goroutine before done is closed.
	results []store.Result
	err     error
	took    time.Duration
	stored  time.Time // r.opt.Now() once ReplaceEvents returned
}

// ErrInterrupted is returned by Stream when Checkpoints.Stop fires. What was
// read up to then is in the store and claimed with the grace held back.
var ErrInterrupted = errors.New("ingest: interrupted")

// Checkpoints makes Stream save progress while it reads a stream that may
// never end, such as a live pipe.
type Checkpoints struct {
	// Every and Records trigger a checkpoint after that much time or that
	// many records since the last one; zero turns each off.
	Every   time.Duration
	Records int
	// Grace is held back from the coverage a checkpoint claims: nothing is
	// claimed after the newest eventTime read minus Grace, because records
	// for that span may still be in delivery (CloudTrail delivers minutes
	// late, and out of order).
	Grace time.Duration
	// Save persists the store; it runs after each checkpoint's claims.
	Save func() error
	// Stop, when closed, ends the read at the next record or read: Stream
	// takes a last checkpoint and returns ErrInterrupted.
	Stop <-chan struct{}
}

type checkpointer struct {
	Checkpoints
	since int
	last  time.Time
	now   func() time.Time
}

// New starts a run.
func New(opt Options) *Run {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Log == nil {
		opt.Log = slog.New(slog.DiscardHandler)
	}
	if opt.BatchSize <= 0 {
		opt.BatchSize = DefaultBatchSize
	}
	r := &Run{opt: opt, tel: opt.Normalizer.Tel, spans: map[timeline.Stream][2]time.Time{}, times: map[string]*seconds{}, seen: map[string]*seconds{},
		windowed: map[timeline.Stream]bool{}}
	if opt.Normalizer.Rules != nil {
		r.ignoredNames = opt.Normalizer.Rules.IgnoredNames()
		r.readerSkip = skipReadOnly(opt.Normalizer.Rules)
	}
	r.started = time.Now()
	if r.tel != nil {
		r.pipe = &r.tel.Pipeline
		r.pipe.Workers.Store(uint64(max(opt.Workers, 1)))
	}
	if opt.Workers > 1 {
		r.par = newParallel(r, opt.Workers)
	}
	return r
}

// input is what one input showed of each account: its streams' spans, the
// account's earliest and latest eventTime, and the widest gap between two
// consecutive eventTimes of the account inside the input.
type input struct {
	streams map[timeline.Stream][2]time.Time
	tenants map[string]tenantSpan
}

type tenantSpan struct {
	from, to time.Time
	widest   time.Duration
}

// File ingests one file: .json is one JSON document, anything else is JSONL;
// a .gz suffix is decompressed first.
func (r *Run) File(ctx context.Context, path string) error {
	return source.File(path).Read(ctx, r.Consumer(nil))
}

// Stream ingests a reader with no file name, such as stdin, as one input:
// JSON lines, or one JSON document when document is set. Gzip is detected
// from its magic bytes, so a compressed pipe needs no flag. ref names the
// input in raw_ref.
//
// With cp, progress is saved as it reads (see Checkpoints); a nil cp reads
// to the end before anything is claimed, as for a file.
func (r *Run) Stream(ctx context.Context, rd io.Reader, ref string, document bool, cp *Checkpoints) error {
	in := source.Input{Ref: ref, Format: source.JSONL, Compression: source.Sniff,
		Open: func() (io.ReadCloser, error) { return io.NopCloser(rd), nil }}
	if document {
		in.Format = source.Document
	}
	return r.input(ctx, in, cp, nil)
}

// Consumer returns the source.Consumer that ingests each byte input a
// source hands it as one input, as File does. A Live input (stdin) runs on
// a context that is not cancelled, so its store calls never fail half-way
// on the stop. With cp (see Checkpoints), cp.Stop ends the read with a
// last checkpoint instead of discarding what was read. Without cp the
// context's end stops the read at the next read call (ErrInterrupted, and
// the input claims nothing); Ctrl-C usually ends the pipe's writer too, and
// when the input reaches its end first, everything read is written and the
// caller can finish the run. Ingest takes no record batches.
func (r *Run) Consumer(cp *Checkpoints) source.Consumer {
	return runConsumer{r: r, cp: cp}
}

type runConsumer struct {
	source.Inputs
	r  *Run
	cp *Checkpoints
}

func (c runConsumer) Input(ctx context.Context, in source.Input) error {
	if in.Live {
		// A stream cannot be deferred or parsed out of order, so it is read
		// sequentially. Any file work queued so far is drained first, so the
		// single writer is idle while the stream's own batches go through it,
		// and later file inputs then run sequentially too.
		if c.r.par != nil {
			err := c.r.par.finish(ctx)
			c.r.par = nil
			if err != nil {
				return err
			}
		}
		if c.cp == nil {
			return c.r.input(context.WithoutCancel(ctx), in, nil, ctx.Done())
		}
		return c.r.input(context.WithoutCancel(ctx), in, c.cp, nil)
	}
	if c.r.par != nil {
		return c.r.par.submit(ctx, in)
	}
	return c.r.input(ctx, in, nil, nil)
}

// input ingests one byte input, with checkpoints when cp is set. Without
// cp, a closed stop ends the read at the next read call (ErrInterrupted).
func (r *Run) input(ctx context.Context, in source.Input, cp *Checkpoints, stop <-chan struct{}) error {
	f, err := in.Open()
	if err != nil {
		return r.damaged(&DamagedInputError{Ref: in.Ref, Err: err})
	}
	defer func() { _ = f.Close() }()
	var rd io.Reader = f
	if cp != nil {
		r.cp = &checkpointer{Checkpoints: *cp, last: time.Now(), now: time.Now}
		defer func() { r.cp = nil }()
		stop = cp.Stop
	}
	if stop != nil {
		rd = &stopReader{r: rd, stop: stop}
	}
	rd, release, err := in.Decode(rd)
	if err != nil {
		return r.damaged(&DamagedInputError{Ref: in.Ref, Err: err})
	}
	defer release()
	if in.Format == source.Document {
		return r.Document(ctx, rd, in.Ref)
	}
	return r.JSONL(ctx, rd, in.Ref)
}

// stopReader ends a read once stop is closed.
type stopReader struct {
	r    io.Reader
	stop <-chan struct{}
}

func (s *stopReader) Read(p []byte) (int, error) {
	select {
	case <-s.stop:
		return 0, ErrInterrupted
	default:
	}
	return s.r.Read(p)
}

// maybeCheckpoint runs after each record while Stream reads with checkpoints.
func (r *Run) maybeCheckpoint(ctx context.Context) error {
	c := r.cp
	c.since++
	if (c.Records > 0 && c.since >= c.Records) || (c.Every > 0 && c.now().Sub(c.last) >= c.Every) {
		return r.checkpoint(ctx)
	}
	return nil
}

func (r *Run) checkpoint(ctx context.Context) error {
	c := r.cp
	c.since, c.last = 0, c.now()
	if err := r.Checkpoint(ctx, c.Grace); err != nil {
		return err
	}
	if r.tel != nil {
		r.tel.Checkpoints.Add(1)
	}
	if c.Save != nil {
		return c.Save()
	}
	return nil
}

// Checkpoint claims coverage for everything read so far, the input still
// being read included, except the newest grace of it: records for that span
// may still be in delivery, and claiming it would make a before value look
// known when a late record would change it. Rows are in the store already.
// Claims only ever grow, so a later checkpoint or the final claim supersedes
// this one. With a window given, nothing is claimed until Finish: the window
// is a statement about complete inputs.
func (r *Run) Checkpoint(ctx context.Context, grace time.Duration) error {
	if err := r.flush(ctx); err != nil {
		return err
	}
	if err := r.mergeSessions(ctx); err != nil {
		return err
	}
	if r.windowGiven() {
		return nil
	}
	var newest time.Time
	for _, sp := range r.spans {
		newest = later(newest, sp[1])
	}
	cut := newest.Add(-grace)
	cur := input{streams: map[timeline.Stream][2]time.Time{}}
	for s, sp := range r.spans {
		if sp[0].After(cut) {
			continue
		}
		cur.streams[s] = [2]time.Time{sp[0], earlier(sp[1], cut)}
	}
	cur.tenants = tenantSpans(r.times, cut.Unix())
	saved := r.inputs
	r.inputs = append(slices.Clone(saved), cur)
	defer func() { r.inputs = saved }()
	return r.joinInputs(ctx)
}

// JSONL ingests JSON lines as one input. ref names the input in raw_ref.
func (r *Run) JSONL(ctx context.Context, rd io.Reader, ref string) error {
	err := cloudtrail.ReadJSONLFiltered(rd, r.readerSkip, func(it cloudtrail.Item) error {
		return step(func() error { return r.stepItem(ctx, it, ref+"#L") })
	})
	return r.endInput(ctx, ref, err)
}

// Document ingests one JSON document as one input.
func (r *Run) Document(ctx context.Context, rd io.Reader, ref string) error {
	err := cloudtrail.ReadDocumentFiltered(rd, r.readerSkip, func(it cloudtrail.Item) error {
		return step(func() error { return r.stepItem(ctx, it, ref+"#") })
	})
	return r.endInput(ctx, ref, err)
}

// stepItem ingests one item, then checkpoints when one is due.
func (r *Run) stepItem(ctx context.Context, it cloudtrail.Item, refPrefix string) error {
	if err := r.item(ctx, it, refPrefix); err != nil {
		return err
	}
	if r.cp != nil {
		return r.maybeCheckpoint(ctx)
	}
	return nil
}

// endInput claims coverage for the input just read. An input that failed
// part-way claims nothing: what it would have held is unknown.
func (r *Run) endInput(ctx context.Context, ref string, readErr error) error {
	// Tell the reader's own failure on a damaged file apart from a context or
	// store error the step callback raised; an interrupt is neither.
	readErr = readFault(ref, readErr)
	if r.cp != nil && errors.Is(readErr, ErrInterrupted) {
		// What was read is kept, claimed with the grace held back.
		if err := r.checkpoint(ctx); err != nil {
			return err
		}
		r.addSeen(r.times)
	}
	spans, times := r.spans, r.times
	r.spans, r.times = map[timeline.Stream][2]time.Time{}, map[string]*seconds{}
	if readErr != nil {
		// As before batching, the events of an input that failed part-way
		// and are not stored yet are dropped with it. A batch already in
		// flight is waited for, so nothing writes after the run returns;
		// its own error comes first, as it would have stopped the read.
		r.pending, r.pendingRows = nil, 0
		if err := r.wait(); err != nil {
			return err
		}
		// A damaged file (bad bytes) may be skipped; a context or store error
		// never is. The valid prefix already written stays in the store, and
		// the file's spans were dropped above, so it claims no coverage.
		var dmg *DamagedInputError
		if errors.As(readErr, &dmg) {
			return r.keepSessions(ctx, r.damaged(dmg))
		}
		return r.keepSessions(ctx, readErr)
	}
	if err := r.flush(ctx); err != nil {
		return err
	}
	r.filesDone.Add(1)
	// The input's spans are taken before its seconds join seen, which may
	// take them over.
	tenants := tenantSpans(times, math.MaxInt64)
	r.addSeen(times)
	if r.windowGiven() {
		for s := range spans {
			r.windowed[s] = true
		}
		return nil
	}
	r.inputs = append(r.inputs, input{streams: spans, tenants: tenants})
	return nil
}

// addSeen adds an input's seconds to seen. An account new to seen takes
// the input's set as it is; the caller must not use times afterwards.
func (r *Run) addSeen(times map[string]*seconds) {
	for tenant, ts := range times {
		if cur := r.seen[tenant]; cur != nil {
			cur.merge(ts)
		} else {
			r.seen[tenant] = ts
		}
	}
}

// tenantSpans gives each account's earliest and latest eventTime at or
// before cut (Unix seconds) and the widest gap between two consecutive ones.
// An account with no eventTime up to cut is left out.
func tenantSpans(times map[string]*seconds, cut int64) map[string]tenantSpan {
	out := make(map[string]tenantSpan, len(times))
	for tenant, ts := range times {
		if sp, ok := ts.span(cut); ok {
			out[tenant] = sp
		}
	}
	return out
}

// joinInputs claims coverage from the inputs of a run read without a
// window. Each input covers, per stream, its earliest to its latest
// eventTime: the claim a single file has always made. Inputs of one account
// join into one claim when the next starts no later than the previous ends
// plus the widest gap either already spans inside (at least the one-second
// precision of eventTime): such a boundary is no evidence of a missing
// file, since a gap that wide is already trusted inside a file. A boundary
// wider than that is a real gap and is never claimed: an October file and a
// December file say nothing about November. Joining sorts the inputs by
// time, so the claim does not depend on the order they were given in.
func (r *Run) joinInputs(ctx context.Context) error {
	byTenant := map[string][]int{}
	for i, in := range r.inputs {
		for tenant := range in.tenants {
			byTenant[tenant] = append(byTenant[tenant], i)
		}
	}
	for tenant, idx := range byTenant {
		slices.SortFunc(idx, func(a, b int) int {
			return r.inputs[a].tenants[tenant].from.Compare(r.inputs[b].tenants[tenant].from)
		})
		var chain []int
		var reach time.Time
		var widest time.Duration
		flush := func() error {
			if len(chain) > 1 && r.tel != nil {
				r.tel.CoverageInputsJoined.Add(uint64(len(chain) - 1))
			}
			return r.claimChain(ctx, tenant, chain)
		}
		for _, i := range idx {
			ts := r.inputs[i].tenants[tenant]
			if len(chain) > 0 && ts.from.After(reach.Add(max(widest, ts.widest, time.Second))) {
				if err := flush(); err != nil {
					return err
				}
				chain = nil
			}
			// The boundary to the next input is judged by the inputs on
			// either side of it, not by every input joined so far.
			if len(chain) == 0 || ts.to.After(reach) {
				widest = ts.widest
			}
			reach = later(reach, ts.to)
			chain = append(chain, i)
		}
		if err := flush(); err != nil {
			return err
		}
	}
	return nil
}

// claimChain claims each stream of the account over the joined inputs.
func (r *Run) claimChain(ctx context.Context, tenant string, chain []int) error {
	spans := map[timeline.Stream][2]time.Time{}
	for _, i := range chain {
		for s, sp := range r.inputs[i].streams {
			if s.Tenant != tenant {
				continue
			}
			if cur, ok := spans[s]; ok {
				sp = [2]time.Time{earlier(cur[0], sp[0]), later(cur[1], sp[1])}
			}
			spans[s] = sp
		}
	}
	for _, s := range slices.SortedFunc(maps.Keys(spans), func(a, b timeline.Stream) int {
		return cmp.Compare(a.Region+"/"+a.EventClass, b.Region+"/"+b.EventClass)
	}) {
		if err := r.claim(ctx, s, spans[s][0], spans[s][1]); err != nil {
			return err
		}
	}
	return nil
}

func earlier(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func later(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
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

// Stats is a cheap snapshot for progress reporting: inputs read to their end
// so far, and records read (0 when telemetry is off). It reads only atomics,
// so a progress goroutine may call it without touching the run's hot path or
// changing the numbers the run measures.
func (r *Run) Stats() (files int64, records uint64) {
	files = r.filesDone.Load()
	if r.tel != nil {
		records = r.tel.RecordsRead.Load()
	}
	return files, records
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
	case cloudtrail.KindSkipped:
		if tel != nil {
			tel.EventsRead.Add(1)
			tel.EventsReadOnly.Add(1)
		}
		observeSkippedInto(r.spans, r.times, it.Skipped)
		return nil
	}
	rec := it.Record
	if tel != nil {
		tel.EventsRead.Add(1)
	}
	r.observe(rec)
	b, rows, ok := r.event(rec, fmt.Sprintf("%s%d", refPrefix, it.Index))
	if !ok {
		return nil
	}
	r.pending = append(r.pending, b)
	r.pendingRows += rows
	if len(r.pending) >= r.opt.BatchSize {
		return r.flushAsync(ctx)
	}
	return nil
}

// EventOf is the store entry for one normalized record, as every write path
// (file ingest, backfill store mode) builds it: its rows, the STS session
// it issued (kept for attribution: later calls signed with the session's key
// are joined to it when the timeline is read), and, for a write that made no
// row, why (normalize.DropReason), so the Unexplained page can show it. ok
// is false when there is nothing to store: a read, a call listed as not a
// change that issued no session, an ignored call, a data event.
func EventOf(n *normalize.Normalizer, rec *cloudtrail.Record, res normalize.Result, rows []timeline.Row) (store.EventBatch, bool) {
	var sessions []timeline.Session
	if s, ok := normalize.SessionOf(rec); ok {
		sessions = []timeline.Session{s}
	}
	var dropped *store.Dropped
	if reason := n.DropReason(rec, res, rows); reason != "" {
		dropped = &store.Dropped{EventSource: rec.EventSource, EventName: rec.EventName, Region: rec.AWSRegion,
			Reason: reason, OccurredAt: rec.EventTime.UTC()}
	}
	if !res.Writes() && sessions == nil && dropped == nil {
		return store.EventBatch{}, false
	}
	k := timeline.EventKey{Org: n.Org, Source: timeline.SourceCloudTrail, Tenant: rec.RecipientAccountID, EventID: rec.EventID}
	b := store.EventBatch{Key: k, Version: n.Rules.NormalizerVersion, Rows: rows, Sessions: sessions, Dropped: dropped}
	if dropped != nil {
		b.Rows = nil
	} else {
		b.SessionsOnly = !res.Writes()
	}
	if !b.SessionsOnly && b.Dropped == nil && len(b.Rows) > 0 {
		b.Raw = rawOf(n, rec, rows[0].RawRef)
	}
	return b, true
}

// rawOf is the redacted copy, or summary, of a record that became rows, or nil when the
// record kept no JSON of its own or cannot be redacted. Only records with
// rows get one, so the store's copies grow with changes, not with traffic.
func rawOf(n *normalize.Normalizer, rec *cloudtrail.Record, rawRef string) *store.RawRecord {
	if len(rec.Raw) == 0 {
		return nil
	}
	tel := n.Tel
	keep := n.Rules.RawRecord
	if n.RawSummary {
		keep = n.Rules.RawSummary
	}
	c, err := keep(rec.Raw, rec.EventSource, rec.EventName, n.Hinter)
	if err != nil {
		if tel != nil {
			tel.RawRecordsFailed.Add(1)
		}
		return nil
	}
	if tel != nil {
		tel.RawRecordsKept.Add(1)
		tel.RawRecordBytes.Add(uint64(len(c.Record)))
		if c.Scrubbed > 0 {
			tel.RawValuesScrubbed.Add(uint64(c.Scrubbed))
		}
		if c.Truncated {
			tel.RawRecordsTruncated.Add(1)
		}
	}
	if n.RawPointer != nil {
		rawRef = n.RawPointer(rawRef)
	}
	if n.RawSummary && tel != nil {
		tel.RawSummaries.Add(1)
		if _, ok := store.RawPlace(rawRef); !ok {
			tel.RawNoPointer.Add(1)
		}
	}
	return &store.RawRecord{OccurredAt: rec.EventTime.UTC(), RawRef: rawRef, Record: c.Record, Bytes: c.Bytes, Truncated: c.Truncated, Summary: n.RawSummary,
		Unredacted: c.Unredacted}
}

// flush sends the pending events to the store as one batch, waits until
// it and any batch already in flight are written, and counts what they did.
// A failed batch stores nothing (Store.ReplaceEvents) and its error names
// the event that failed.
func (r *Run) flush(ctx context.Context) error {
	if err := r.flushAsync(ctx); err != nil {
		return err
	}
	return r.wait()
}

// flushAsync sends the pending events to the store as one batch without
// waiting for it, so the next batch is read and normalized while this one
// is written: on a database the write and the parse then overlap instead of
// adding up. A batch already in flight is waited for first, and its error,
// if any, is returned before anything more is sent: after a failed batch
// nothing more is written, as when every flush waited.
func (r *Run) flushAsync(ctx context.Context) error {
	if err := r.wait(); err != nil {
		return err
	}
	if len(r.pending) == 0 {
		return nil
	}
	batch, rows := r.pending, r.pendingRows
	r.pending, r.pendingRows = r.pending[:0:0], 0
	r.send(ctx, &inflight{batch: batch, rows: rows})
	if r.opt.SessionMerge == nil {
		return nil
	}
	for i := range batch {
		r.staged += len(batch[i].Sessions)
	}
	if r.staged >= r.opt.SessionBatch {
		return r.mergeAsync(ctx)
	}
	return nil
}

// mergeAsync starts a session merge (Options.SessionMerge) after the batch
// in flight, without waiting for it, so the read goes on while it runs.
func (r *Run) mergeAsync(ctx context.Context) error {
	if err := r.wait(); err != nil {
		return err
	}
	if r.opt.SessionMerge == nil || r.staged == 0 {
		return nil
	}
	r.staged = 0
	if r.tel != nil {
		r.tel.SessionMerges.Add(1)
	}
	r.send(ctx, &inflight{merge: true})
	return nil
}

// mergeSessions merges the staged sessions and waits for it.
func (r *Run) mergeSessions(ctx context.Context) error {
	if err := r.mergeAsync(ctx); err != nil {
		return err
	}
	return r.wait()
}

// keepSessions merges the staged sessions before a run stops with err, an
// input that was damaged or could not be read, so the run leaves the
// sessions of its written batches in place, as when each batch wrote its
// own. A store error never gets here: after a failed write nothing more
// is written, and the staged sessions wait for the next open. It runs even when ctx was cancelled (an
// interrupt): those batches committed, and their sessions belong with
// them. A nil err returns nil and merges nothing.
func (r *Run) keepSessions(ctx context.Context, err error) error {
	if err == nil || r.staged == 0 {
		return err
	}
	if merr := r.mergeSessions(context.WithoutCancel(ctx)); merr != nil {
		return errors.Join(err, merr)
	}
	return err
}

// send starts f, a batch or a merge, beside the read; the caller has
// waited for the one before it.
func (r *Run) send(ctx context.Context, f *inflight) {
	f.done = make(chan struct{})
	r.inflight = f
	st, merge, clock := r.opt.Store, r.opt.SessionMerge, r.opt.Now
	go func() {
		defer close(f.done)
		start := time.Now()
		if f.merge {
			f.err = merge(ctx)
		} else {
			f.results, f.err = st.ReplaceEvents(ctx, f.batch)
		}
		f.took = time.Since(start)
		f.stored = clock()
	}()
}

// wait waits for the batch in flight, if any, and counts what it did. Its
// counters and log lines are written here, on the reading goroutine, so
// nothing but the store call itself runs beside the read.
func (r *Run) wait() error {
	f := r.inflight
	if f == nil {
		return nil
	}
	select {
	case <-f.done:
	default:
		// Timed only when the store is still busy, so a batch that is
		// already written costs no clock read.
		t := time.Now()
		<-f.done
		r.storeWait += time.Since(t)
	}
	r.inflight = nil
	if f.merge {
		if r.tel != nil {
			r.tel.SessionMergeUS.Add(uint64(f.took.Microseconds()))
		}
	} else {
		r.opt.StoreTel.Batch(f.rows, f.took)
	}
	if f.err != nil {
		return fmt.Errorf("ingest: %w", f.err)
	}
	tel, now := r.tel, f.stored
	for i, got := range f.results {
		if got.SkippedOlder > 0 {
			if r.older++; r.older <= maxLoggedBad {
				r.opt.Log.Warn("event left as stored: a newer rule set wrote it", "event_id", f.batch[i].Key.EventID, "this_version", f.batch[i].Version)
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
	}
	return nil
}

func (r *Run) observe(rec *cloudtrail.Record) { observeInto(r.spans, r.times, rec) }

// skipReadOnly drops records that normalization would classify as ReadOnly
// straight from the rule set, before the full parse: a record marked
// readOnly with no rule for its call. STS and IAM Identity Center sources are
// never skipped because a successful AssumeRole-shaped call stores a session
// even when it is marked readOnly. The cheap extract has already checked the
// fields a record needs; the skipped item still carries what coverage reads.
func skipReadOnly(rs *rules.Set) cloudtrail.SkipFunc {
	return func(readOnly bool, eventSource, eventName string) bool {
		if !readOnly || rs.Lookup(eventSource, eventName) != nil {
			return false
		}
		return eventSource != "sts.amazonaws.com" && eventSource != "sso.amazonaws.com"
	}
}

// observeInto records one record's eventTime in the given per-input spans and
// seconds, as observe does for the sequential run's own maps. A parse worker
// calls it with its input's local maps, so no two goroutines share them.
func observeInto(spans map[timeline.Stream][2]time.Time, times map[string]*seconds, rec *cloudtrail.Record) {
	observeAt(spans, times, timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: rec.RecipientAccountID, Region: rec.AWSRegion, EventClass: rec.EventClass()}, rec.EventTime.UTC())
}

// observeSkippedInto records a skipped read-only record's eventTime in the
// given per-input spans and seconds, from the coverage fields the reader
// extracted before skipping the full parse. It matches observeInto on the
// same record's stream and time.
func observeSkippedInto(spans map[timeline.Stream][2]time.Time, times map[string]*seconds, sk cloudtrail.SkippedInfo) {
	observeAt(spans, times, timeline.Stream{Source: timeline.SourceCloudTrail, Tenant: sk.AccountID, Region: sk.Region, EventClass: sk.EventClass}, sk.EventTime.UTC())
}

func observeAt(spans map[timeline.Stream][2]time.Time, times map[string]*seconds, s timeline.Stream, t time.Time) {
	sp, ok := spans[s]
	if !ok || t.Before(sp[0]) {
		sp[0] = t
	}
	if !ok || t.After(sp[1]) {
		sp[1] = t
	}
	spans[s] = sp
	ts := times[s.Tenant]
	if ts == nil {
		ts = newSeconds()
		times[s.Tenant] = ts
	}
	ts.add(t.Unix())
}

// event normalizes one record for the sequential path, with the run's own
// normalizer and telemetry.
func (r *Run) event(rec *cloudtrail.Record, ref string) (store.EventBatch, int, bool) {
	return r.eventWith(r.opt.Normalizer, rec, ref)
}

// eventWith normalizes one record into its store entry and counts what it made
// into n's telemetry. n is the run's normalizer or a copy of it whose Tel is a
// per-file counter, so a parse worker counts into its own Ingest. rows is the
// normalized row count (what the sequential path adds to pendingRows); ok is
// false when nothing is stored.
func (r *Run) eventWith(n *normalize.Normalizer, rec *cloudtrail.Record, ref string) (b store.EventBatch, rows int, ok bool) {
	// observed-time is wall-clock at parse (opt.Now, injectable for tests): with
	// parallel workers it is stamped by whichever worker runs, so observed_at is
	// not worker-order-stable. Attribution and change rows use event times, not
	// this, so they stay identical across worker counts; observed_at is audit-only.
	now := r.opt.Now()
	nrows, res := n.Normalize(rec, ref, now)
	b, ok = EventOf(n, rec, res, nrows)
	if !ok {
		return store.EventBatch{}, 0, false
	}
	if tel := n.Tel; tel != nil {
		if len(b.Sessions) > 0 {
			tel.SessionsRecorded.Add(1)
		}
		if b.Dropped != nil {
			tel.EventsDropped.Add(1)
		}
	}
	return b, len(nrows), true
}

// Finish completes the run and claims coverage. When the caller gave the
// window the inputs cover (--window-from, --window-to), every stream seen
// is claimed over that window; otherwise the inputs' own spans are claimed
// (joinInputs).
func (r *Run) Finish(ctx context.Context) error {
	if r.par != nil {
		err := r.par.finish(ctx)
		r.par = nil
		if err != nil {
			return err
		}
	}
	if err := r.flush(ctx); err != nil {
		return err
	}
	if p := r.pipe; p != nil {
		p.AddDur(&p.ReadUS, time.Since(r.started))
		p.AddDur(&p.StoreWaitUS, r.storeWait)
		r.storeWait = 0
	}
	if err := r.mergeSessions(ctx); err != nil {
		return err
	}
	if err := r.recordTrailEvidence(ctx); err != nil {
		return err
	}
	if !r.windowGiven() {
		return r.joinInputs(ctx)
	}
	for s := range r.windowed {
		if err := r.claim(ctx, s, r.opt.WindowFrom, r.opt.WindowTo); err != nil {
			return err
		}
	}
	return nil
}

// recordTrailEvidence records, for each trail stop window in the store, what
// the inputs of this run show of the account around it: the first and last
// eventTime strictly inside the window, and the latest eventTime before the
// stopped trail was created. The view reads them as evidence that another
// trail kept recording the account (view.Coverage.AddTrails). They are
// facts about the inputs, so a later run adds its own.
func (r *Run) recordTrailEvidence(ctx context.Context) error {
	if len(r.seen) == 0 {
		return nil
	}
	windows, err := view.StopWindows(ctx, r.opt.Store, r.opt.Normalizer.Org)
	if err != nil {
		return fmt.Errorf("ingest: trail evidence: %w", err)
	}
	sorted := make(map[string]sortedSeconds, len(r.seen))
	for tenant, ts := range r.seen {
		sorted[tenant] = ts.sorted()
	}
	n := 0
	for _, w := range windows {
		ts := r.seen[w.Tenant]
		if ts.empty() {
			continue
		}
		v := sorted[w.Tenant]
		var ivs [][2]int64
		// The first and last eventTime strictly inside the window.
		if first, ok := v.firstAfter(w.From.Unix()); ok {
			last, inside := v.lastBefore(math.MaxInt64)
			if !w.Open {
				last, inside = v.lastBefore(w.To.Unix())
				inside = inside && first < w.To.Unix()
			}
			if inside {
				ivs = append(ivs, [2]int64{first, last})
			}
		}
		if !w.Created.IsZero() {
			if k, ok := v.lastBefore(w.Created.Unix()); ok {
				ivs = append(ivs, [2]int64{k, k})
			}
		}
		for _, iv := range ivs {
			s := timeline.Stream{Source: w.Source, Tenant: w.Tenant}
			ev := timeline.Interval{Stream: s, From: time.Unix(iv[0], 0).UTC(), To: time.Unix(iv[1], 0).UTC(),
				Status: timeline.CoverageEventsSeen, Reason: "events of the account around a trail stop"}
			if err := r.opt.Store.AddCoverage(ctx, r.opt.Normalizer.Org, ev); err != nil {
				return fmt.Errorf("ingest: trail evidence: %w", err)
			}
			n++
		}
	}
	if r.tel != nil {
		r.tel.TrailEvidence.Add(uint64(n))
	}
	return nil
}
