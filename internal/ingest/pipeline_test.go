package ingest

import (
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
