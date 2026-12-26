package telemetry

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSources(t *testing.T) {
	var none *Sources
	if none.For("file") != nil || none.Snapshot() != nil {
		t.Fatal("a nil Sources must count nothing")
	}
	s := &Sources{}
	if s.Snapshot() != nil {
		t.Fatal("no source read: want no sources object")
	}
	f := s.For("file")
	f.Inputs.Add(2)
	f.Bytes.Add(100)
	if s.For("file") != f {
		t.Fatal("For must return the same counters for one name")
	}
	l := s.For("lookup")
	l.Batches.Add(3)
	l.Records.Add(7)
	got, err := json.Marshal(s.Snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"file":{"bytes":100,"inputs":2},"lookup":{"batches":3,"records":7}}`; string(got) != want {
		t.Errorf("snapshot %s, want %s", got, want)
	}
	for _, f := range SourceFields() {
		if !strings.HasPrefix(f[0], "sources.") || f[1] == "" {
			t.Errorf("bad field doc %q", f)
		}
	}
}
