package ingest

// Parallel file ingest (Options.Workers > 1). The CPU profile of a backfill
// is mostly per-record parse and normalize, so file inputs are parsed on
// several goroutines; the store is still written by one goroutine, in input
// order, so the stored result and the telemetry are identical at any Workers.
//
// How identity is kept: each worker parses one file, reading only the run's
// immutable normalizer and counting into a per-file Ingest of its own, and
// streams its parsed events to the writer in bounded chunks rather than
// holding the whole file's events. The single writer takes the files in the
// order the inputs were submitted (their --in order) and, per file, appends
// its events as batches, merges its telemetry into the run's, and merges its
// spans, exactly as the sequential endInput does. The write order is the same
// concatenation of files a sequential run produces, so every store write and
// every batch boundary matches; and because a file's telemetry is folded in
// only when the writer reaches it, the counters reflect the files a
// sequential run would have read (it stops at the first failure), not
// whatever the workers raced ahead to parse.
//
// Keeping every worker busy: the writer must take files in order, so a file
// that takes long to parse (one large file among many small ones, as S3
// delivers them) holds up everything after it. The workers therefore take
// files from one queue in input order and may run far ahead of the writer:
// up to readAheadFiles files may be submitted and not yet written, so while
// the writer waits for the large file, the other workers parse the files
// after it. Before, at most Workers files could be ahead of the writer, so
// the other workers finished their files and then sat idle until the large
// file was written.
//
// Memory stays bounded: a worker streams records out of its file, and the
// events parsed for files the writer has not reached yet share one budget
// of readAheadChunks chunks (eventBudget); a worker waits for the budget or
// for the writer to reach its file, whichever comes first. Once the writer
// has reached a file, its worker stays at most chunkQueue chunks ahead. A
// file waiting to be written holds its events (within the budget) and its
// metadata (spans, seconds, telemetry), not its whole parsed contents.
//
// No deadlock: the workers start files in input order, so the file the
// writer needs next has always been started, and its worker never waits for
// the budget, only for the writer to take its chunks.

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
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

// chunkMsg is one message from a parse worker to the writer. A non-final
// message carries a bounded batch of parsed events. The final message carries
// any remaining events and the file's metadata (spans, malformed records,
// telemetry, and read error); final == true ends the file's stream.
type chunkMsg struct {
	events []parsedEvent
	final  bool
	spans  map[timeline.Stream][2]time.Time
	times  map[string]*seconds
	bad    []badRec
	// tel holds this file's telemetry; the writer merges it into the run's in
	// input order. nil when the run has telemetry off.
	tel *telemetry.Ingest
	err error
	// tok is how many events of the read-ahead budget the message holds;
	// the writer returns them once it has written the message.
	tok int
}

// chunkQueue bounds the chunks the worker of the file being written may be
// ahead of the writer, and chunkEvents bounds one chunk; with the read-ahead
// budget for the files after it, memory does not grow with a file's size.
const (
	chunkQueue  = 2
	chunkEvents = 256
)

// fileJob is one submitted input and the queue of messages its worker hands
// to the writer.
type fileJob struct {
	seq int
	ctx context.Context
	in  source.Input
	// msgs are the messages handed over and not yet taken by the writer;
	// cond, on mu, signals a change. A queue grows only as far as the budget
	// lets it while the writer has not reached the file, and to chunkQueue
	// messages once it has, so an idle file holds no preallocated buffer.
	mu   sync.Mutex
	cond *sync.Cond
	msgs []chunkMsg
	// head is set when the writer starts on this file; from then on its
	// worker hands events over without taking them from the budget.
	head atomic.Bool
}

// parallel runs the parse workers and the single writer. submit is called
// once per file input, in input order, by the one goroutine reading the
// source; the writer consumes jobs strictly in that order.
type parallel struct {
	r *Run
	// window bounds the files submitted but not yet written: how far the
	// input listing and the workers may run ahead of the writer.
	window chan struct{}
	// queue hands submitted files to the workers in input order, so the file
	// the writer needs next has always been started before any later one.
	queue chan *fileJob
	// budget bounds the events parsed ahead of the writer for files it has
	// not reached yet, over all of them: a worker takes a message's events
	// from it before handing the message over, and the writer returns them
	// when the message is written.
	budget eventBudget
	done   chan struct{}  // closed when the writer has drained
	wg     sync.WaitGroup // parse workers
	seq    int            // next input index; only submit touches it

	// windowWait is the time submit blocked on window; only submit touches
	// it, and finish adds it to the run's pipeline telemetry.
	windowWait time.Duration

	mu       sync.Mutex // guards jobs, closed and firstErr; cond waits on it
	cond     *sync.Cond
	jobs     []*fileJob // appended by submit, in seq order
	firstErr error
	closed   bool
}

// newParallel starts the workers and the writer goroutine. workers > 1.
func newParallel(r *Run, workers int) *parallel {
	window, chunks := readAheadFiles(workers), readAheadChunks(workers)
	p := &parallel{
		r:      r,
		window: make(chan struct{}, window),
		queue:  make(chan *fileJob, window),
		done:   make(chan struct{}),
	}
	p.budget.free = chunks * r.chunkSize()
	p.budget.cond = sync.NewCond(&p.budget.mu)
	p.cond = sync.NewCond(&p.mu)
	p.wg.Add(workers)
	for range workers {
		go p.work()
	}
	go p.writeLoop()
	return p
}

// readAheadFiles is how many files may be submitted but not yet written.
// On a synthetic S3-shaped day (3,456 small files and 6 large ones), 8
// workers parse about 4,000 small files in the time one large file takes;
// 256 per worker (2,048 at 8 workers) was as fast as no limit, and a file
// waiting to be written holds a few KiB of metadata besides its events,
// which the budget bounds (docs/benchmarks/ingest-worker-scaling.txt).
func readAheadFiles(workers int) int { return 256 * workers }

// readAheadChunks is how many full chunks of events may wait, over every
// file the writer has not reached yet: 8 per worker (64, about 16,000 events,
// at 8 workers). Half of it left the large files' workers waiting for the
// budget (docs/benchmarks/ingest-worker-scaling.txt).
func readAheadChunks(workers int) int { return 8 * workers }

// chunkSize is the events a worker sends in one message.
func (r *Run) chunkSize() int { return min(r.opt.BatchSize, chunkEvents) }

// eventBudget counts the events that may be parsed ahead of the writer.
type eventBudget struct {
	mu   sync.Mutex
	cond *sync.Cond
	free int
}

// take takes n events from the budget, waiting while too few are free,
// unless the writer reaches the file first (head): then it takes nothing.
// It returns how many it took and how long it waited.
func (b *eventBudget) take(n int, head *atomic.Bool) (int, time.Duration) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.free >= n {
		b.free -= n
		return n, 0
	}
	t := time.Now()
	for b.free < n && !head.Load() {
		b.cond.Wait()
	}
	if b.free < n {
		return 0, time.Since(t)
	}
	b.free -= n
	return n, time.Since(t)
}

// give returns n events to the budget and wakes the waiting workers; n == 0
// only wakes them (the writer reached a file).
func (b *eventBudget) give(n int) {
	b.mu.Lock()
	b.free += n
	b.cond.Broadcast()
	b.mu.Unlock()
}

// work parses queued files, one at a time, until the queue is closed.
func (p *parallel) work() {
	defer p.wg.Done()
	var idle time.Duration
	defer func() {
		if pipe := p.r.pipe; pipe != nil {
			pipe.AddDur(&pipe.WorkerIdleUS, idle)
		}
	}()
	for {
		var j *fileJob
		var ok bool
		select {
		case j, ok = <-p.queue:
		default:
			t := time.Now()
			j, ok = <-p.queue
			idle += time.Since(t)
		}
		if !ok {
			return
		}
		if p.err() != nil {
			j.put(chunkMsg{final: true})
			continue
		}
		p.r.parseInput(p, j)
	}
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
// already queued or being written, so read-ahead and memory stay bounded. It
// always returns nil (never the run's error), so the source reads every input
// and the caller always reaches Finish, which drains this pipeline; the
// writer, not the source, decides what an error discards. Once a file has
// failed, inputs still to come are not parsed: their records would otherwise
// be counted at a higher worker count only (read-ahead), and nothing of them
// is ever stored anyway.
func (p *parallel) submit(ctx context.Context, in source.Input) error {
	select {
	case p.window <- struct{}{}:
	default:
		t := time.Now()
		p.window <- struct{}{}
		p.windowWait += time.Since(t)
	}
	j := &fileJob{seq: p.seq, ctx: ctx, in: in}
	j.cond = sync.NewCond(&j.mu)
	p.seq++
	p.mu.Lock()
	p.jobs = append(p.jobs, j)
	p.cond.Signal()
	p.mu.Unlock()
	p.queue <- j // never blocks: the queue holds as many files as the window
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
	p.cond.Broadcast()
	p.mu.Unlock()
	close(p.queue)
	p.wg.Wait()
	<-p.done
	if pipe := p.r.pipe; pipe != nil {
		pipe.AddDur(&pipe.WindowWaitUS, p.windowWait)
	}
	return p.err()
}

// writeLoop writes jobs in submission order. The writer processes each file's
// chunk stream until its final message, then releases the submit slot. The
// first file that fails still has its valid prefix written, then nothing more
// is written; later jobs are drained (their chunks discarded) so the workers
// never block on a full channel.
func (p *parallel) writeLoop() {
	defer close(p.done)
	failed := false
	var idle time.Duration // writer waiting for a job to be submitted
	defer func() {
		if pipe := p.r.pipe; pipe != nil {
			pipe.AddDur(&pipe.WriterWaitUS, idle)
		}
	}()
	for idx := 0; ; idx++ {
		p.mu.Lock()
		if idx >= len(p.jobs) && !p.closed {
			t := time.Now()
			for idx >= len(p.jobs) && !p.closed {
				p.cond.Wait()
			}
			idle += time.Since(t)
		}
		if idx >= len(p.jobs) {
			p.mu.Unlock()
			return
		}
		j := p.jobs[idx]
		p.mu.Unlock()
		j.head.Store(true)
		p.budget.give(0)
		var err error
		if !failed {
			err = p.writeJob(j, false)
		} else {
			err = p.writeJob(j, true)
		}
		if err != nil {
			p.setErr(err)
			failed = true
		}
		<-p.window
	}
}

// writeEvents appends events to the run's pending batch and flushes a full
// batch asynchronously, exactly as sequential item() does.
func (p *parallel) writeEvents(ctx context.Context, events []parsedEvent) error {
	r := p.r
	for _, ev := range events {
		r.pending = append(r.pending, ev.batch)
		r.pendingRows += ev.rows
		if len(r.pending) >= r.opt.BatchSize {
			if err := r.flushAsync(ctx); err != nil {
				return err
			}
		}
	}
	return nil
}

// writeJob writes one file's event stream and metadata, mirroring sequential
// item() and endInput exactly. When skip is true an earlier file has failed:
// the job's channel is drained and discarded without touching the store,
// telemetry or coverage.
func (p *parallel) writeJob(j *fileJob, skip bool) error {
	r := p.r
	storeErr := false
	var jobErr error
	var waited time.Duration // writer waiting for this file's next chunk
	defer func() {
		if pipe := r.pipe; pipe != nil {
			pipe.AddDur(&pipe.WriterWaitUS, waited)
		}
	}()
	for {
		msg := j.next(&waited)
		if !skip && !storeErr && len(msg.events) > 0 {
			if err := p.writeEvents(j.ctx, msg.events); err != nil {
				storeErr = true
				jobErr = err
			}
		}
		if msg.tok > 0 {
			p.budget.give(msg.tok)
		}
		if !msg.final {
			continue
		}
		if skip {
			return nil
		}
		if msg.tel != nil {
			r.tel.Merge(msg.tel)
		}
		if !storeErr {
			for _, b := range msg.bad {
				if r.bad++; r.bad <= maxLoggedBad {
					r.opt.Log.Warn("skipping malformed record", "at", b.at, "err", b.err)
				}
			}
		}
		if storeErr {
			// endInput's error path on a store failure: nothing of the
			// unflushed remainder is written and the error is the store's.
			r.pending, r.pendingRows = nil, 0
			return jobErr
		}
		if msg.err != nil {
			// endInput's error path: drop the unflushed remainder, wait for
			// the batch in flight, then skip damage or report the error.
			r.pending, r.pendingRows = nil, 0
			if err := r.wait(); err != nil {
				return err
			}
			var dmg *DamagedInputError
			if errors.As(msg.err, &dmg) {
				return r.keepSessions(j.ctx, r.damaged(dmg))
			}
			return r.keepSessions(j.ctx, msg.err)
		}
		// endInput's success path: flush the remainder and wait before the
		// input's coverage is merged, so a batch never spans two inputs.
		if err := r.flush(j.ctx); err != nil {
			r.pending, r.pendingRows = nil, 0
			return err
		}
		r.filesDone.Add(1)
		tenants := tenantSpans(msg.times, math.MaxInt64)
		r.addSeen(msg.times)
		if r.windowGiven() {
			for s := range msg.spans {
				r.windowed[s] = true
			}
			return nil
		}
		r.inputs = append(r.inputs, input{streams: msg.spans, tenants: tenants})
		return nil
	}
}

// put appends msg to the file's queue. Once the writer has reached the file,
// a message that holds no budget waits while chunkQueue messages are queued,
// so a worker stays only a few chunks ahead of the writer; before that, only
// the budget bounds the queue (put is called after the budget was taken).
// It returns how long it waited.
func (j *fileJob) put(msg chunkMsg) time.Duration {
	var waited time.Duration
	j.mu.Lock()
	if msg.tok == 0 && j.head.Load() && len(j.msgs) >= chunkQueue {
		t := time.Now()
		for len(j.msgs) >= chunkQueue {
			j.cond.Wait()
		}
		waited = time.Since(t)
	}
	j.msgs = append(j.msgs, msg)
	j.cond.Broadcast()
	j.mu.Unlock()
	return waited
}

// next takes the file's next message, waiting until there is one; the wait
// is added to waited.
func (j *fileJob) next(waited *time.Duration) chunkMsg {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.msgs) == 0 {
		t := time.Now()
		for len(j.msgs) == 0 {
			j.cond.Wait()
		}
		*waited += time.Since(t)
	}
	msg := j.msgs[0]
	j.msgs[0] = chunkMsg{}
	j.msgs = j.msgs[1:]
	j.cond.Broadcast()
	return msg
}

// fileParser is one worker's view while reading a file: the metadata and
// telemetry of the input, and the bounded queue of parsed events it streams
// to the writer.
type fileParser struct {
	r         *Run
	p         *parallel
	job       *fileJob
	started   time.Time     // when the worker began the file
	blocked   time.Duration // time blocked handing chunks to the writer
	nf        *normalize.Normalizer
	tel       *telemetry.Ingest
	spans     map[timeline.Stream][2]time.Time
	times     map[string]*seconds
	bad       []badRec
	events    []parsedEvent
	chunkSize int
}

// parseInput reads one file input on a worker goroutine, streaming its
// parsed events to ch. It mirrors Run.input/JSONL/Document minus the store:
// it opens and decodes the input, normalizes each record into its own
// telemetry, and sends the events in bounded chunks, ending with a final
// message carrying the file's metadata and read error. Open, decode and read
// errors are classified by readFault, exactly as the sequential path does.
func (r *Run) parseInput(p *parallel, j *fileJob) {
	ctx, in := j.ctx, j.in
	w := &fileParser{r: r, p: p, job: j, started: time.Now(), spans: map[timeline.Stream][2]time.Time{}, times: map[string]*seconds{},
		chunkSize: r.chunkSize()}
	nf := r.opt.Normalizer
	if r.tel != nil {
		w.tel = telemetry.NewIngest(r.opt.Now())
		w.tel.TrackIgnored(r.ignoredNames)
		c := *r.opt.Normalizer
		c.Tel = w.tel
		nf = &c
	}
	w.nf = nf
	f, err := in.Open()
	if err != nil {
		w.finish(&DamagedInputError{Ref: in.Ref, Err: err})
		return
	}
	defer func() { _ = f.Close() }()
	rd, release, err := in.Decode(f)
	if err != nil {
		w.finish(&DamagedInputError{Ref: in.Ref, Err: err})
		return
	}
	defer release()
	stepFn := func(refPrefix string) func(cloudtrail.Item) error {
		return func(it cloudtrail.Item) error {
			return step(func() error {
				if err := ctx.Err(); err != nil {
					return err
				}
				w.parseItem(it, refPrefix)
				return nil
			})
		}
	}
	var readErr error
	if in.Format == source.Document {
		readErr = cloudtrail.ReadDocumentFiltered(rd, r.readerSkip, stepFn(in.Ref+"#"))
	} else {
		readErr = cloudtrail.ReadJSONLFiltered(rd, r.readerSkip, stepFn(in.Ref+"#L"))
	}
	w.finish(readFault(in.Ref, readErr))
}

// parseItem normalizes one item into the worker's stream, counting it into
// the per-file telemetry exactly as the sequential item() counts into the
// run's. The malformed warning is only recorded here; the writer prints it in
// input order so the capped set of warnings matches.
func (w *fileParser) parseItem(it cloudtrail.Item, refPrefix string) {
	tel := w.tel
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
		if len(w.bad) < maxLoggedBad {
			w.bad = append(w.bad, badRec{at: fmt.Sprintf("%s%d", refPrefix, it.Index), err: it.Err})
		}
		return
	case cloudtrail.KindSkipped:
		if tel != nil {
			tel.EventsRead.Add(1)
			tel.EventsReadOnly.Add(1)
		}
		observeSkippedInto(w.spans, w.times, it.Skipped)
		return
	}
	rec := it.Record
	if tel != nil {
		tel.EventsRead.Add(1)
	}
	observeInto(w.spans, w.times, rec)
	b, rows, ok := w.r.eventWith(w.nf, rec, fmt.Sprintf("%s%d", refPrefix, it.Index))
	if !ok {
		return
	}
	w.events = append(w.events, parsedEvent{batch: b, rows: rows})
	if len(w.events) >= w.chunkSize {
		w.send()
	}
}

// send flushes the worker's buffered events as one chunk to the writer.
func (w *fileParser) send() {
	if len(w.events) == 0 {
		return
	}
	w.put(chunkMsg{events: w.events})
	w.events = nil
}

// put hands one message to the writer. Until the writer has reached the
// file, a message with events first takes a budget token, so the events
// parsed ahead of the writer stay bounded over all files; the wait for a
// token ends as soon as a token is free or the writer reaches the file.
// Waits are timed only when they block.
func (w *fileParser) put(msg chunkMsg) {
	if n := len(msg.events); n > 0 && !w.job.head.Load() {
		var waited time.Duration
		msg.tok, waited = w.p.budget.take(n, &w.job.head)
		w.blocked += waited
	}
	w.blocked += w.job.put(msg)
}

// finish sends the final chunk with any remaining events and the file's
// metadata, ending the file's stream.
func (w *fileParser) finish(err error) {
	msg := chunkMsg{events: w.events, final: true, spans: w.spans, times: w.times, bad: w.bad, tel: w.tel, err: err}
	w.events = nil
	w.put(msg)
	// After the final message, but before parseInput returns and the worker
	// is counted done, so Finish sees these additions.
	if p := w.r.pipe; p != nil {
		p.Files.Add(1)
		p.AddDur(&p.ParseUS, time.Since(w.started)-w.blocked)
		p.AddDur(&p.HandoffWaitUS, w.blocked)
	}
}
