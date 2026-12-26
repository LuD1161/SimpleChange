package telemetry

import (
	"maps"
	"testing"
)

func TestRawReads(t *testing.T) {
	var off *RawReads
	off.Count("ok")
	if off.Snapshot() != nil || new(RawReads).Snapshot() != nil {
		t.Error("counters without a read")
	}
	r := &RawReads{}
	for _, o := range []string{"ok", "ok", "gone", "no such outcome"} {
		r.Count(o)
	}
	if got := r.Snapshot(); !maps.Equal(got, map[string]uint64{"ok": 2, "gone": 1}) {
		t.Errorf("%v", got)
	}
	if len(RawReadFields()) != len(rawOutcomes) {
		t.Error("an outcome is not documented")
	}
}
