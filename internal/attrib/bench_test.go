package attrib

import (
	"compress/gzip"
	"os"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/ingest"
	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// BenchmarkAttribute attributes every event of the fixed-seed corpus
// (testdata/corpus) with telemetry on and off: the counters must not
// slow attribution beyond the noise (AGENTS.md "Never taint the
// measurement"). `make bench` runs it.
func BenchmarkAttribute(b *testing.B) {
	f, err := os.Open("../../testdata/corpus/aws-2000.jsonl.gz")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		b.Fatal(err)
	}
	m := store.NewMemory()
	n := &normalize.Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill}
	r := ingest.New(ingest.Options{Normalizer: n, Store: m, Now: func() time.Time { return t0 }})
	if err := r.JSONL(ctx, zr, "corpus"); err != nil {
		b.Fatal(err)
	}
	for _, mode := range []string{"telemetry=off", "telemetry=on"} {
		b.Run(mode, func(b *testing.B) {
			b.ReportAllocs()
			events := 0
			for b.Loop() {
				var tel *Telemetry
				if mode == "telemetry=on" {
					tel = &Telemetry{}
				}
				eng, err := NewForStore(ctx, m, "o", Options{Tel: tel})
				if err != nil {
					b.Fatal(err)
				}
				evs, err := AttributeStore(ctx, m, "o", eng)
				if err != nil {
					b.Fatal(err)
				}
				events = len(evs)
			}
			b.ReportMetric(float64(events), "events/op")
		})
	}
}
