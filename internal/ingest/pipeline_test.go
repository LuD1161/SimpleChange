package ingest

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/source"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// pipelineOf ingests the files at the given worker count and returns the
// run's pipeline timings.
func pipelineOf(t *testing.T, paths []string, workers int) map[string]uint64 {
	t.Helper()
	tel := telemetry.NewIngest(now)
	r := New(Options{Normalizer: &normalize.Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill, Tel: tel},
		Store: store.NewMemory(), Now: func() time.Time { return now }, Workers: workers})
	src, err := source.Paths(paths, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Read(ctx, r.Consumer(nil)); err != nil {
		t.Fatal(err)
	}
	if err := r.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	return telemetry.Summarize(telemetry.Run{}, now, "", "", "", tel, nil).Pipeline
}

// The read phase is timed at any worker count, and the parallel path counts
// every file it parsed. The timings stay out of the ingest counters, which
// must not change with the worker count (TestWorkersDoNotChangeResults).
func TestPipelineTelemetry(t *testing.T) {
	paths := corpusFiles(t, 6)
	seq := pipelineOf(t, paths, 1)
	if seq["workers"] != 1 || seq["files"] != 0 || seq["read_us"] == 0 {
		t.Errorf("sequential pipeline %v", seq)
	}
	par := pipelineOf(t, paths, 3)
	if par["workers"] != 3 || par["files"] != 6 || par["read_us"] == 0 || par["parse_us"] == 0 {
		t.Errorf("parallel pipeline %v", par)
	}
	if s := telemetry.Summarize(telemetry.Run{}, now, "", "", "", telemetry.NewIngest(now), nil); s.Pipeline != nil {
		t.Errorf("a run that read nothing reports a pipeline: %v", s.Pipeline)
	}
}

// A file that is slow to parse does not hold up the files after it: the
// workers go on parsing later files while the writer waits for the slow
// one. Here the first file cannot finish until a file well past the worker
// count has been opened, which needs the read-ahead to go past the workers.
func TestWorkersParseAheadOfSlowFile(t *testing.T) {
	const workers = 2
	dir := t.TempDir()
	release := make(chan struct{})
	var once sync.Once
	var inputs []source.Input
	last := 6 * workers
	for i := 0; i <= last; i++ {
		p := filepath.Join(dir, fmt.Sprintf("f%02d.jsonl", i))
		rec := ctRecord(fmt.Sprintf("e%d", i), fmt.Sprintf("2026-10-01T00:%02d:00Z", i), "us-east-1", "PutBucketPolicy", `,"bucketPolicy":{}`)
		if err := os.WriteFile(p, []byte(rec+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		in := source.Input{Ref: p, Format: source.JSONL, Compression: source.Plain}
		switch i {
		case 0:
			in.Open = func() (io.ReadCloser, error) {
				select {
				case <-release:
				case <-time.After(10 * time.Second):
					return nil, errors.New("the later files were never opened")
				}
				return os.Open(p)
			}
		case last:
			in.Open = func() (io.ReadCloser, error) {
				once.Do(func() { close(release) })
				return os.Open(p)
			}
		default:
			in.Open = func() (io.ReadCloser, error) { return os.Open(p) }
		}
		inputs = append(inputs, in)
	}
	m := store.NewMemory()
	r := New(Options{Normalizer: &normalize.Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill},
		Store: m, Now: func() time.Time { return now }, Workers: workers})
	c := r.Consumer(nil)
	for _, in := range inputs {
		if err := c.Input(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := m.EntityRows(ctx, "o", "arn:aws:s3:::b")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != last+1 {
		t.Errorf("rows %d, want %d", len(rows), last+1)
	}
}

// With tiny batches a chunk holds one or three events, so the read-ahead
// budget is a few dozen events and workers wait for it and for the writer
// all the time; the stored result and the counters still match a
// sequential run.
func TestWorkersDoNotChangeResultsUnderTightBudget(t *testing.T) {
	paths := corpusFiles(t, 40)
	for _, batch := range []int{1, 3} {
		wantSnap, wantIngest, err := ingestFilesBatch(t, paths, 1, batch)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range []int{2, 8} {
			snap, ingest, err := ingestFilesBatch(t, paths, w, batch)
			if err != nil {
				t.Fatal(err)
			}
			if snap != wantSnap {
				t.Errorf("batch %d workers=%d stored a different result than workers=1", batch, w)
			}
			if !reflect.DeepEqual(ingest, wantIngest) {
				t.Errorf("batch %d workers=%d counters differ:\nworkers=1 %v\nworkers=%d %v", batch, w, wantIngest, w, ingest)
			}
		}
	}
}

// The budget hands out events while it has them, makes a taker wait when it
// has too few, and lets a waiting taker go without taking anything once the
// writer reaches its file.
func TestEventBudget(t *testing.T) {
	var b eventBudget
	b.cond = sync.NewCond(&b.mu)
	b.free = 10
	var head atomic.Bool
	if got, _ := b.take(6, &head); got != 6 {
		t.Fatalf("took %d, want 6", got)
	}
	done := make(chan int)
	go func() {
		got, _ := b.take(6, &head)
		done <- got
	}()
	select {
	case got := <-done:
		t.Fatalf("took %d with only 4 free", got)
	case <-time.After(20 * time.Millisecond):
	}
	b.give(6)
	if got := <-done; got != 6 {
		t.Fatalf("after give took %d, want 6", got)
	}
	go func() {
		got, _ := b.take(10, &head)
		done <- got
	}()
	time.Sleep(10 * time.Millisecond)
	head.Store(true)
	b.give(0)
	if got := <-done; got != 0 {
		t.Fatalf("the file's turn came but it took %d events", got)
	}
	if b.free != 4 {
		t.Errorf("free %d, want 4", b.free)
	}
}
