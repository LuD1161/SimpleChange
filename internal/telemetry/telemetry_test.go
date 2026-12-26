package telemetry

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestLagBuckets(t *testing.T) {
	cases := map[time.Duration]int{-time.Second: 0, 0: 0, 999 * time.Millisecond: 0, time.Second: 1, 3 * time.Second: 2, 4 * time.Second: 3, 1 << 62: lagBuckets - 1}
	for d, want := range cases {
		if got := lagBucket(d); got != want {
			t.Errorf("lagBucket(%v) = %d, want %d", d, got, want)
		}
	}
	if lagLabel(0) != "lt_1" || lagLabel(3) != "lt_8" || !strings.HasPrefix(lagLabel(lagBuckets-1), "ge_") {
		t.Errorf("labels %s %s %s", lagLabel(0), lagLabel(3), lagLabel(lagBuckets-1))
	}
}

func TestNilIsOff(t *testing.T) {
	var ing *Ingest
	ing.Evidence(EvidenceRoot)
	ing.Lag(time.Second)
	ing.Unclassified("s", "n", true)
	ing.TrackIgnored([]string{"a/b"})
	ing.Ignored(0)
	if ing.IgnoredCounts() != nil {
		t.Error("nil ingest counted ignored calls")
	}
	ing.RowStored(time.Now())
	s := Summarize(Run{}, time.Now(), "src", "", "v", nil, nil)
	if s.Ingest != nil || s.Read != nil || len(s.Shares) != 0 {
		t.Errorf("summary of nothing: %+v", s)
	}
}

func TestSummaryAndFile(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ing := NewIngest(start)
	ing.TrackIgnored([]string{"states.amazonaws.com/SendTaskSuccess", "ecr.amazonaws.com/UploadLayerPart", "ssm.amazonaws.com/PutInventory"})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				ing.RowsSuccess.Add(1)
				ing.Evidence(EvidenceSessionName)
				ing.Lag(time.Duration(j) * time.Second)
				ing.Unclassified("s3.amazonaws.com", "PutBucketCors", false)
				ing.Ignored(0)
				if j%2 == 0 {
					ing.Ignored(1)
				}
				ing.Ignored(7) // an index past the list counts only in the total
			}
		}()
	}
	wg.Wait()
	ing.RowsAfterUnknown.Add(100)
	ing.RowStored(start.Add(5 * time.Millisecond))
	ing.RowStored(start.Add(time.Hour)) // only the first counts
	rd := &Read{}
	rd.Befores.Add(4)
	rd.BeforeKnown.Add(3)
	rd.ActorNone.Add(1)
	rd.ActorLow.Add(1)
	run := NewRun("run-1", "timeline ingest", []string{"timeline", "ingest"}, start)
	s := Summarize(run, start.Add(2*time.Second), "aws.cloudtrail", "backfill", "v1", ing, rd)
	if s.DurationMS != 2000 || s.Evidence["session_name_self_asserted"] != 400 || s.Unclassified["s3.amazonaws.com/PutBucketCors"] != 400 {
		t.Errorf("summary %+v", s)
	}
	if s.Ingest["events_ignored"] != 1000 || len(s.Ignored) != 2 || s.Ignored["states.amazonaws.com/SendTaskSuccess"] != 400 || s.Ignored["ecr.amazonaws.com/UploadLayerPart"] != 200 {
		t.Errorf("ignored %d %v", s.Ingest["events_ignored"], s.Ignored)
	}
	if c := ing.IgnoredCounts(); len(c) != 2 || c[0] != (IgnoredCount{"states.amazonaws.com/SendTaskSuccess", 400}) || c[1].Count != 200 {
		t.Errorf("ignored counts %v", c)
	}
	if s.Shares["after_unknown"] != 0.25 || s.Shares["before_unknown"] != 0.25 || s.Shares["no_linkable_actor"] != 0.5 {
		t.Errorf("shares %v", s.Shares)
	}
	if s.FirstRowMS == nil || *s.FirstRowMS != 5 {
		t.Errorf("first row %v", s.FirstRowMS)
	}
	var total uint64
	for _, v := range s.LagSeconds {
		total += v
	}
	if total != 400 {
		t.Errorf("lag histogram holds %d, want 400", total)
	}
	path := filepath.Join(t.TempDir(), "sub", "tel.jsonl")
	for i := 0; i < 2; i++ {
		if err := AppendFile(path, s); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	var back Summary
	if len(lines) != 2 || json.Unmarshal([]byte(lines[1]), &back) != nil || back.Schema != SchemaVersion || back.Run.Machine.CPUs == 0 {
		t.Errorf("file: %d lines, %+v", len(lines), back)
	}
	if err := AppendFile(filepath.Join(path, "x"), s); err == nil {
		t.Error("a path under a file was accepted")
	}
	if err := WriteJSONL(failWriter{}, s); err == nil {
		t.Error("write error not returned")
	}
	if BuildVersion() == "" || len(Fields()) < 30 {
		t.Error("version or field docs empty")
	}
	var buf bytes.Buffer
	s.Error = "stopped"                                                         // only a failed run carries it
	s.Redaction = "off"                                                         // only a run with redaction off carries it
	s.Serve = NewServe([]string{"api"}).Summary(map[string]OrgSummary{"o": {}}) // only serve lines carry it
	_ = WriteJSONL(&buf, s)
	for _, f := range Fields() {
		top := strings.SplitN(f[0], ".", 2)[0]
		if !strings.Contains(buf.String(), `"`+top) {
			t.Errorf("documented field %s is not in the summary", f[0])
		}
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestVersionFrom(t *testing.T) {
	if v := versionFrom(nil); v != "devel" {
		t.Errorf("no settings: %s", v)
	}
	s := []debug.BuildSetting{{Key: "vcs.revision", Value: "abc"}, {Key: "vcs.modified", Value: "true"}}
	if v := versionFrom(s); v != "abc+dirty" {
		t.Errorf("dirty: %s", v)
	}
}

func TestBuildVersionPrefersReleaseVersion(t *testing.T) {
	old := Version
	t.Cleanup(func() { Version = old })
	Version = "0.1.0"
	if v := BuildVersion(); v != "0.1.0" {
		t.Errorf("release build: %s", v)
	}
}

func TestStoreCounters(t *testing.T) {
	var off *Store
	off.Batch(3, time.Second)
	off.EntityRead(time.Second)
	if off.Snapshot() != nil {
		t.Error("nil store counters gave a snapshot")
	}
	s := &Store{}
	s.Batch(500, 3*time.Microsecond)
	s.Batch(2, -time.Second)
	s.EntityRead(time.Hour)
	got := s.Snapshot()
	if got["batches"] != uint64(2) || got["batch_rows"] != uint64(502) || got["batch_latency_us_sum"] != uint64(3) || got["entity_reads"] != uint64(1) {
		t.Errorf("snapshot %v", got)
	}
	if h := got["batch_latency_us_histogram"].(map[string]uint64); h["lt_1"] != 1 || h["lt_4"] != 1 {
		t.Errorf("batch histogram %v", h)
	}
	if h := got["entity_read_latency_us_histogram"].(map[string]uint64); h["ge_67108864"] != 1 {
		t.Errorf("read histogram %v", h)
	}
	if len(StoreFields()) == 0 {
		t.Error("no store fields documented")
	}
	if PeakRSS() == 0 {
		t.Error("peak RSS not read")
	}
}
