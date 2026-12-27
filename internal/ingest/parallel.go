package ingest

// Parallel file ingest (Options.Workers > 1). The CPU profile of a backfill
// is mostly per-record parse and normalize, so file inputs are parsed on
// several goroutines; the store is still written by one goroutine, in input
// order, so the stored result and the telemetry are identical at any Workers.
//
// How identity is kept: each worker parses one whole file into a fileResult
// (its events in file order, its own spans and seconds, its malformed records,
// and its own telemetry), reading only the run's immutable normalizer and
// counting into a per-file Ingest of its own. The single writer takes the
// results back in the order the inputs were submitted (their --in order) and,
// per file, writes its events as batches, merges its telemetry into the run's,
// and merges its spans, exactly as the sequential endInput does. The write
// order is the same concatenation of files a sequential run produces, so every
// store write and every batch boundary matches; and because a file's telemetry
// is folded in only when the writer reaches it, the counters reflect the files
// a sequential run would have read (it stops at the first failure), not
// whatever the workers raced ahead to parse.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/source"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// parsedEvent is one record's store entry and the row count the sequential
// path would add to pendingRows for it (len of the normalized rows, which is
// not len(batch.Rows) when the event was dropped or kept for its session).
type parsedEvent struct {
	batch store.EventBatch
	rows  int
}

// badRec is one malformed record's location and error, logged by the writer
// in input order so the capped warnings are the same ones a sequential run
// would print.
type badRec struct {
	at  string
	err error
}

// fileResult is one input parsed whole, ready for the writer.
type fileResult struct {
	seq    int
	ctx    context.Context
	events []parsedEvent
	spans  map[timeline.Stream][2]time.Time
	times  map[string]*seconds
	bad    []badRec
	// tel holds this file's telemetry; the writer merges it into the run's in
	// input order. nil when the run has telemetry off.
	tel *telemetry.Ingest
	err error
}

// parallel runs the parse workers and the single writer. submit is called
// once per file input, in input order, by the one goroutine reading the
// source; the writer consumes results strictly in that order.
type parallel struct {
	r        *Run
	sem      chan struct{}   // bounds files parsed at once to Workers
	results  chan fileResult // workers -> writer
	done     chan struct{}   // closed when the writer has drained
	wg       sync.WaitGroup  // parse workers
	seq      int             // next input index; only submit touches it
	mu       sync.Mutex      // guards firstErr and closed
	firstErr error
	closed   bool
}

// newParallel starts the writer goroutine. workers > 1.
func newParallel(r *Run, workers int) *parallel {
	p := &parallel{
		r:       r,
		sem:     make(chan struct{}, workers),
		results: make(chan fileResult, workers),
		done:    make(chan struct{}),
	}
	go p.writeLoop()
	return p
}

// err returns the first error seen, if any.
func (p *parallel) err() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.firstErr
}

func (p *parallel) setErr(err error) {
	p.mu.Lock()
	if p.firstErr == nil {
		p.firstErr = err
	}
	p.mu.Unlock()
}

// submit queues one file input for parsing. It blocks while Workers files are
// already in flight, so read-ahead and memory stay bounded. It always returns
// nil (never the run's error), so the source reads every input and the caller
// always reaches Finish, which drains this pipeline; the writer, not the
// source, decides what an error discards. Once a file has failed, inputs still
// to come are not parsed: their records would otherwise be counted at a higher
// worker count only (read-ahead), and nothing of them is ever stored anyway.
func (p *parallel) submit(ctx context.Context, in source.Input) error {
	p.sem <- struct{}{}
	seq := p.seq
	p.seq++
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		defer func() { <-p.sem }()
		var fr fileResult
		if p.err() == nil {
			fr = p.r.parseInput(ctx, in)
		}
		fr.seq, fr.ctx = seq, ctx
		p.results <- fr
	}()
	return nil
}

// finish stops accepting inputs, waits for every worker and for the writer to
// drain, and returns the run's first error. It is idempotent.
func (p *parallel) finish(context.Context) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		<-p.done
		return p.err()
	}
	p.closed = true
	p.mu.Unlock()
	p.wg.Wait()
	close(p.results)
	<-p.done
	return p.err()
}

// writeLoop writes results in submission order. A result that arrives early
// waits in buf until its turn. The first file that fails still has its valid
// prefix written (writeOne), then nothing more is written; the loop keeps
// draining so the workers never block on a full channel.
func (p *parallel) writeLoop() {
	defer close(p.done)
	buf := map[int]fileResult{}
	next := 0
	failed := false
	for fr := range p.results {
		buf[fr.seq] = fr
		for {
			f, ok := buf[next]
			if !ok {
				break
			}
			delete(buf, next)
			next++
			if failed {
				continue
			}
			// writeOne commits the file's full batches either way, so a file
			// that fails after a valid prefix stores exactly what a sequential
			// run's already-flushed batches store; it returns f.err once that
			// prefix is in the store.
			if err := p.writeOne(f); err != nil {
				p.setErr(err)
				failed = true
			}
		}
	}
}

// writeOne writes one file's events and, when it read cleanly, merges its
// spans. It mirrors the sequential path exactly: the append/flush loop is
// item(), and the tail is endInput. It runs only on the writer goroutine, so
// it alone touches the run's pending batch, its inputs and seen, and the
// store. A file that failed part-way (fr.err set) keeps the full batches its
// valid prefix already filled and drops only the unflushed remainder, exactly
// as endInput's error path does, so the stored result does not depend on how
// many workers parsed the files; it claims no coverage and returns fr.err.
func (p *parallel) writeOne(fr fileResult) error {
	r := p.r
	// Fold this file's telemetry into the run's here, where the writer reaches
	// it in input order. Files after the first failure are never written, so
	// their telemetry is never merged: the counters reflect only what a
	// sequential run, stopping at the first failure, would have read, however
	// far the workers raced ahead.
	if fr.tel != nil {
		r.tel.Merge(fr.tel)
	}
	for _, ev := range fr.events {
		r.pending = append(r.pending, ev.batch)
		r.pendingRows += ev.rows
		if len(r.pending) >= r.opt.BatchSize {
			if err := r.flushAsync(fr.ctx); err != nil {
				return err
			}
		}
	}
	// The malformed warnings read before the point of failure are logged in
	// input order whether or not the file failed, as the sequential path logs
	// them inline as it reads.
	for _, b := range fr.bad {
		if r.bad++; r.bad <= maxLoggedBad {
			r.opt.Log.Warn("skipping malformed record", "at", b.at, "err", b.err)
		}
	}
	if fr.err != nil {
		// endInput's error path: the full batches of the valid prefix are
		// already in the store (flushAsync above, and the one still in
		// flight); drop the unflushed remainder, wait for the batch in flight,
		// and report the error without claiming coverage for this file.
		r.pending, r.pendingRows = nil, 0
		if err := r.wait(); err != nil {
			return err
		}
		// A damaged file may be skipped; returning nil leaves the writer's
		// failed flag unset, so later files are still written. A context or
		// store error is never damage and stops the run as before.
		var dmg *DamagedInputError
		if errors.As(fr.err, &dmg) {
			return r.damaged(dmg)
		}
		return fr.err
	}
	// endInput's success path: flush the remainder and wait before the input's
	// coverage is merged, so a batch never spans two inputs.
	if err := r.flush(fr.ctx); err != nil {
		return err
	}
	r.filesDone.Add(1)
	tenants := tenantSpans(fr.times, math.MaxInt64)
	r.addSeen(fr.times)
	if r.windowGiven() {
		for s := range fr.spans {
			r.windowed[s] = true
		}
		return nil
	}
	r.inputs = append(r.inputs, input{streams: fr.spans, tenants: tenants})
	return nil
}

// parseInput reads one file input whole into a fileResult, on a worker
// goroutine. It mirrors Run.input/JSONL/Document minus the store: it opens
// and decodes the input, then normalizes each record into the result. An
// open, decode or read error is kept in fr.err; what was parsed before it is
// discarded by the writer, so a file that fails part-way contributes nothing
// (file inputs are all-or-nothing here, unlike the streaming path).
func (r *Run) parseInput(ctx context.Context, in source.Input) fileResult {
	fr := fileResult{spans: map[timeline.Stream][2]time.Time{}, times: map[string]*seconds{}}
	// Count into a per-file telemetry with the same ignore-list indexes as the
	// run's, through a shallow copy of the normalizer; the writer merges it in
	// input order. With telemetry off, nf is the run's normalizer unchanged.
	nf := r.opt.Normalizer
	if r.tel != nil {
		fr.tel = telemetry.NewIngest(r.opt.Now())
		fr.tel.TrackIgnored(r.ignoredNames)
		c := *r.opt.Normalizer
		c.Tel = fr.tel
		nf = &c
	}
	f, err := in.Open()
	if err != nil {
		fr.err = &DamagedInputError{Ref: in.Ref, Err: err}
		return fr
	}
	defer func() { _ = f.Close() }()
	rd, release, err := in.Decode(f)
	if err != nil {
		fr.err = &DamagedInputError{Ref: in.Ref, Err: err}
		return fr
	}
	defer release()
	stepFn := func(refPrefix string) func(cloudtrail.Item) error {
		return func(it cloudtrail.Item) error {
			return step(func() error {
				if err := ctx.Err(); err != nil {
					return err
				}
				r.parseItem(&fr, nf, it, refPrefix)
				return nil
			})
		}
	}
	// readFault names a damaged file in fr.err and separates it from a context
	// cancellation the callback raised; the writer decides what to do with it.
	if in.Format == source.Document {
		fr.err = readFault(in.Ref, cloudtrail.ReadDocument(rd, stepFn(in.Ref+"#")))
	} else {
		fr.err = readFault(in.Ref, cloudtrail.ReadJSONL(rd, stepFn(in.Ref+"#L")))
	}
	return fr
}

// parseItem normalizes one item into fr, counting it into nf's per-file
// telemetry exactly as the sequential item() counts into the run's. The
// malformed warning is only recorded here; the writer prints it in input order
// so the capped set of warnings matches.
func (r *Run) parseItem(fr *fileResult, nf *normalize.Normalizer, it cloudtrail.Item, refPrefix string) {
	tel := fr.tel
	if tel != nil {
		tel.RecordsRead.Add(1)
	}
	switch it.Kind {
	case cloudtrail.KindNotRecord:
		if tel != nil {
			tel.RecordsNotCloudTrail.Add(1)
		}
		return
	case cloudtrail.KindMalformed:
		if tel != nil {
			tel.RecordsMalformed.Add(1)
		}
		fr.bad = append(fr.bad, badRec{at: fmt.Sprintf("%s%d", refPrefix, it.Index), err: it.Err})
		return
	}
	rec := it.Record
	if tel != nil {
		tel.EventsRead.Add(1)
	}
	observeInto(fr.spans, fr.times, rec)
	b, rows, ok := r.eventWith(nf, rec, fmt.Sprintf("%s%d", refPrefix, it.Index))
	if ok {
		fr.events = append(fr.events, parsedEvent{batch: b, rows: rows})
	}
}
