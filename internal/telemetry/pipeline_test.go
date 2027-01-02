package telemetry

import (
	"testing"
	"time"
)

func TestPipelineSnapshot(t *testing.T) {
	var nilp *Pipeline
	nilp.AddDur(nil, time.Second) // nil receiver: no-op
	if nilp.Snapshot() != nil {
		t.Error("nil pipeline has a snapshot")
	}
	p := &Pipeline{}
	if p.Snapshot() != nil {
		t.Error("a pipeline with no read time has a snapshot")
	}
	p.AddDur(&p.ReadUS, 1500*time.Microsecond)
	p.AddDur(&p.ParseUS, -time.Second) // negative: ignored
	p.AddDur(&p.StoreWaitUS, 2*time.Millisecond)
	p.Workers.Store(4)
	s := p.Snapshot()
	if s["read_us"] != 1500 || s["parse_us"] != 0 || s["store_wait_us"] != 2000 || s["workers"] != 4 {
		t.Errorf("snapshot %v", s)
	}
	for _, f := range PipelineFields() {
		k := f[0][len("ingest_pipeline."):]
		if _, ok := s[k]; !ok {
			t.Errorf("documented field %s is not in the snapshot", f[0])
		}
	}
	if len(PipelineFields()) != len(s) {
		t.Errorf("%d fields documented, %d in the snapshot", len(PipelineFields()), len(s))
	}
}
