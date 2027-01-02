package telemetry

import (
	"sync/atomic"
	"time"
)

// Pipeline times where a file ingest spends its read phase: parsing files,
// waiting to hand parsed events to the single store writer in input order,
// the writer waiting for the next file's events, and the writer waiting for
// the store. Each goroutine adds up its own durations in local variables and
// adds them here once per file (a worker, the writer) or once per run, so the
// hot path takes no lock and makes no I/O; a wait is timed only when it
// actually blocks. The summary is written once, at exit.
//
// All methods accept a nil receiver and then do nothing.
type Pipeline struct {
	Workers atomic.Uint64 // parse workers (1 when sequential)
	Files   atomic.Uint64 // file inputs parsed
	// ReadUS is the wall time from the start of the run until every input
	// was written to the store, before coverage is claimed.
	ReadUS atomic.Uint64
	// ParseUS is the time workers spent opening, decoding and parsing files,
	// summed over files, without HandoffWaitUS.
	ParseUS atomic.Uint64
	// HandoffWaitUS is the time workers were blocked handing parsed events to
	// the writer: waiting for the read-ahead budget while the writer had not
	// reached their file yet, or for the writer to take the events handed
	// before.
	HandoffWaitUS atomic.Uint64
	// WorkerIdleUS is the time workers waited with no file to parse.
	WorkerIdleUS atomic.Uint64
	// WindowWaitUS is the time the input listing was blocked because as many
	// files as allowed were already parsed or being parsed but not written.
	WindowWaitUS atomic.Uint64
	// WriterWaitUS is the time the writer waited for the file it writes next
	// to hand it events (or to be submitted at all).
	WriterWaitUS atomic.Uint64
	// StoreWaitUS is the time the writer (or the sequential reader) waited
	// for the store batch in flight to commit.
	StoreWaitUS atomic.Uint64
}

// AddDur adds d to c in microseconds; nil-safe on the Pipeline.
func (p *Pipeline) AddDur(c *atomic.Uint64, d time.Duration) {
	if p == nil || d <= 0 {
		return
	}
	c.Add(uint64(d / time.Microsecond))
}

// Snapshot returns the summary's "ingest_pipeline" object, or nil when the
// run read nothing through the pipeline.
func (p *Pipeline) Snapshot() map[string]uint64 {
	if p == nil || p.ReadUS.Load() == 0 {
		return nil
	}
	return map[string]uint64{
		"workers": p.Workers.Load(), "files": p.Files.Load(), "read_us": p.ReadUS.Load(),
		"parse_us": p.ParseUS.Load(), "handoff_wait_us": p.HandoffWaitUS.Load(), "worker_idle_us": p.WorkerIdleUS.Load(),
		"window_wait_us": p.WindowWaitUS.Load(), "writer_wait_us": p.WriterWaitUS.Load(), "store_wait_us": p.StoreWaitUS.Load(),
	}
}

// PipelineFields documents the pipeline counters, for docs/telemetry.md.
func PipelineFields() [][2]string {
	return [][2]string{
		{"ingest_pipeline.workers", "Ingest: files parsed at once (`--workers`); 1 when the run read sequentially."},
		{"ingest_pipeline.files", "File inputs parsed on the workers; 0 when the run read sequentially."},
		{"ingest_pipeline.read_us", "Wall time from the start of the run until every input was written to the store, in microseconds; coverage claims, the session cleanup and the stored answers come after it."},
		{"ingest_pipeline.parse_us", "Time the workers spent opening, decompressing and parsing files, summed over files, without handoff_wait_us. Divided by read_us it is the average number of busy workers."},
		{"ingest_pipeline.handoff_wait_us", "Time the workers were blocked handing parsed events to the single store writer, which writes files in input order: for a file the writer has not reached yet, waiting for the read-ahead budget those files share (8 chunks of 256 events per worker); for the file being written, waiting for the writer to take its chunks. High when the store is the limit."},
		{"ingest_pipeline.worker_idle_us", "Time the workers waited with no file to parse."},
		{"ingest_pipeline.window_wait_us", "Time the input listing waited because as many files as allowed (256 per worker) were queued, parsed or being parsed but not yet written."},
		{"ingest_pipeline.writer_wait_us", "Time the store writer waited for the file it writes next to hand it events: the writer is idle, so parsing that file is the limit."},
		{"ingest_pipeline.store_wait_us", "Time the writer (or, with one worker, the reader) waited for a store batch to commit: the store is the limit."},
	}
}
