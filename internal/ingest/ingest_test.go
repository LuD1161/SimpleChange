package ingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/source"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
	"github.com/LuD1161/SimpleChange/internal/view"
)

var (
	ctx = context.Background()
	now = time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC)
)

const (
	create = `{"eventVersion":"1.10","eventID":"e-1","eventTime":"2026-10-25T00:00:00Z","eventSource":"s3.amazonaws.com","eventName":"CreateBucket","awsRegion":"us-east-1","recipientAccountId":"111111111111","requestParameters":{"bucketName":"b"},"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/u"}}`
	policy = `{"eventVersion":"1.10","eventID":"e-2","eventTime":"2026-10-25T00:05:00Z","eventSource":"s3.amazonaws.com","eventName":"PutBucketPolicy","awsRegion":"eu-west-1","recipientAccountId":"111111111111","requestParameters":{"bucketName":"b","bucketPolicy":{}},"userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/u"}}`
)

func newRun(t *testing.T, tel *telemetry.Ingest, opt Options) (*Run, *store.Memory) {
	t.Helper()
	m := store.NewMemory()
	opt.Normalizer = &normalize.Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill, Tel: tel}
	opt.Store = m
	opt.Now = func() time.Time { return now }
	return New(opt), m
}

func TestFileShapes(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(create + "\n" + policy + "\n"))
	_ = zw.Close()
	files := []string{
		write("a.jsonl", []byte(create+"\n"+policy+"\n{bad\n"+`{"uuid":"okta"}`+"\n")),
		write("b.json", []byte(`{"Records":[`+create+`,`+policy+`]}`)),
		write("c.jsonl.gz", gz.Bytes()),
		write("d.json.gz", gz.Bytes()[:5]),
	}
	tel := telemetry.NewIngest(now)
	var logs bytes.Buffer
	r, m := newRun(t, tel, Options{Log: slog.New(slog.NewTextHandler(&logs, nil))})
	for _, f := range files[:3] {
		if err := r.File(ctx, f); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	if err := r.File(ctx, files[3]); err == nil {
		t.Error("a truncated gzip was accepted")
	}
	if err := r.File(ctx, filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing file was accepted")
	}
	if err := r.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	if tel.RowsWritten.Load() != 2 || tel.RowsDeduplicated.Load() != 4 || tel.RecordsMalformed.Load() != 1 || tel.RecordsNotCloudTrail.Load() != 1 {
		t.Errorf("written %d dedup %d malformed %d other %d", tel.RowsWritten.Load(), tel.RowsDeduplicated.Load(), tel.RecordsMalformed.Load(), tel.RecordsNotCloudTrail.Load())
	}
	if !strings.Contains(logs.String(), "a.jsonl#L3") {
		t.Errorf("malformed record not located in the log: %s", logs.String())
	}
	rows, _ := m.EntityRows(ctx, "o", "arn:aws:s3:::b")
	if len(rows) != 2 || rows[0].RawRef != files[0]+"#L1" {
		t.Errorf("rows %+v", rows)
	}
	cov, _ := m.Coverage(ctx, "o")
	// Each region is its own stream and gets its own span; the same span
	// claimed by several files is stored once.
	if len(cov) != 2 {
		t.Fatalf("coverage %+v", cov)
	}
	for _, iv := range cov {
		want := time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)
		if iv.Region == "eu-west-1" {
			want = want.Add(5 * time.Minute)
		}
		if !iv.From.Equal(want) || !iv.To.Equal(want) || iv.Status != timeline.CoverageBackfilled {
			t.Errorf("interval %+v", iv)
		}
	}
}

func TestWindowAndEmpty(t *testing.T) {
	from, to := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	r, m := newRun(t, nil, Options{WindowFrom: from, WindowTo: to})
	if err := r.JSONL(ctx, strings.NewReader(create), "x"); err != nil {
		t.Fatal(err)
	}
	_ = r.Finish(ctx)
	cov, _ := m.Coverage(ctx, "o")
	if len(cov) != 1 || !cov[0].From.Equal(from) || !cov[0].To.Equal(to) {
		t.Errorf("window coverage %+v", cov)
	}
	r, m = newRun(t, nil, Options{})
	_ = r.Finish(ctx)
	if cov, _ := m.Coverage(ctx, "o"); len(cov) != 0 {
		t.Errorf("empty input claimed coverage %+v", cov)
	}
}

func TestStopsOnCancelAndStoreError(t *testing.T) {
	r, _ := newRun(t, nil, Options{})
	c, cancel := context.WithCancel(ctx)
	cancel()
	if err := r.JSONL(c, strings.NewReader(create), "x"); !errors.Is(err, context.Canceled) {
		t.Errorf("cancel: %v", err)
	}
	r2 := New(Options{Normalizer: r.opt.Normalizer, Store: failStore{store.NewMemory()}})
	if err := r2.Document(ctx, strings.NewReader(create), "x"); err == nil {
		t.Error("store error not returned")
	}
	r3 := New(Options{Normalizer: r.opt.Normalizer, Store: coverageFails{store.NewMemory()}})
	if err := r3.JSONL(ctx, strings.NewReader(create), "x"); err != nil {
		t.Fatal(err)
	}
	if err := r3.Finish(ctx); err == nil {
		t.Error("coverage error not returned")
	}
	r4 := New(Options{Normalizer: r.opt.Normalizer, Store: coverageFails{store.NewMemory()}, WindowFrom: now.Add(-time.Hour), WindowTo: now})
	_ = r4.JSONL(ctx, strings.NewReader(create), "x")
	if err := r4.Finish(ctx); err == nil {
		t.Error("window coverage error not returned")
	}
}

type failStore struct{ *store.Memory }

func (failStore) ReplaceEvent(context.Context, timeline.EventKey, string, []timeline.Row) (store.Result, error) {
	return store.Result{}, errors.New("down")
}

func (failStore) ReplaceEvents(context.Context, []store.EventBatch) ([]store.Result, error) {
	return nil, errors.New("down")
}

type coverageFails struct{ *store.Memory }

func (coverageFails) AddCoverage(context.Context, string, timeline.Interval) error {
	return errors.New("down")
}

// corpus is a fixed-seed SimpleEvents corpus (testdata/corpus/README.md).
func corpus(b *testing.B) []byte {
	b.Helper()
	f, err := os.Open("../../testdata/corpus/aws-2000.jsonl.gz")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		b.Fatal(err)
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(zr); err != nil {
		b.Fatal(err)
	}
	return buf.Bytes()
}

// BenchmarkIngest measures the whole write path over the corpus with
// telemetry on and off. The difference is telemetry's overhead; it must stay
// within measurement noise (AGENTS.md "Never taint the measurement").
func BenchmarkIngest(b *testing.B) {
	data := corpus(b)
	rs := rules.MustDefault()
	for _, mode := range []string{"telemetry=off", "telemetry=on"} {
		b.Run(mode, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			b.ReportAllocs()
			for b.Loop() {
				var tel *telemetry.Ingest
				var st *telemetry.Store
				if mode == "telemetry=on" {
					tel, st = telemetry.NewIngest(now), &telemetry.Store{}
				}
				r := New(Options{Normalizer: &normalize.Normalizer{Rules: rs, Org: "o", Mode: timeline.ModeBackfill, Tel: tel},
					Store: store.Instrumented(store.NewMemory(), st), StoreTel: st})
				if err := r.JSONL(ctx, bytes.NewReader(data), "corpus"); err != nil {
					b.Fatal(err)
				}
				if err := r.Finish(ctx); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// benchCorpusDir writes nFiles files, each the whole corpus, to a temp dir
// and returns their paths. Synthetic only (the fixed-seed SimpleEvents
// corpus), replicated to a size where parse cost is worth parallelizing.
func benchCorpusDir(b *testing.B, nFiles int) ([]string, int64) {
	b.Helper()
	data := corpus(b)
	dir := b.TempDir()
	paths := make([]string, nFiles)
	for i := range nFiles {
		p := filepath.Join(dir, fmt.Sprintf("part-%03d.jsonl", i))
		if err := os.WriteFile(p, data, 0o644); err != nil {
			b.Fatal(err)
		}
		paths[i] = p
	}
	return paths, int64(len(data)) * int64(nFiles)
}

func benchIngest(b *testing.B, paths []string, workers int, progress bool) {
	rs := rules.MustDefault()
	for b.Loop() {
		tel := telemetry.NewIngest(now)
		st := &telemetry.Store{}
		r := New(Options{Normalizer: &normalize.Normalizer{Rules: rs, Org: "o", Mode: timeline.ModeBackfill, Tel: tel},
			Store: store.Instrumented(store.NewMemory(), st), Now: func() time.Time { return now }, StoreTel: st, Workers: workers})
		var pr *Progress
		if progress {
			// 24h interval: the sampler runs but never prints, so this
			// measures only the per-run setup and the final Stop sample.
			pr = NewProgress(io.Discard, r, len(paths), 24*time.Hour, func() time.Time { return now })
		}
		src, err := source.Paths(paths, nil, false)
		if err != nil {
			b.Fatal(err)
		}
		if err := src.Read(ctx, r.Consumer(nil)); err != nil {
			b.Fatal(err)
		}
		if err := r.Finish(ctx); err != nil {
			b.Fatal(err)
		}
		if pr != nil {
			pr.Stop()
		}
	}
}

// BenchmarkIngestWorkers measures the whole file-ingest path over a replicated
// corpus at several worker counts, from one harness: workers=1 is the
// before, the rest the after. The stored result is identical at every value
// (TestWorkersDoNotChangeResults); this measures only the speed-up.
func BenchmarkIngestWorkers(b *testing.B) {
	paths, nbytes := benchCorpusDir(b, 32)
	for _, w := range []int{1, 2, 4, 8} {
		b.Run(fmt.Sprintf("workers=%d", w), func(b *testing.B) {
			b.SetBytes(nbytes)
			b.ReportAllocs()
			benchIngest(b, paths, w, false)
		})
	}
}

// BenchmarkIngestProgress measures the progress reporter's overhead: the same
// ingest with progress off versus on. It must stay within measurement noise
// (AGENTS.md "Never taint the measurement").
func BenchmarkIngestProgress(b *testing.B) {
	paths, nbytes := benchCorpusDir(b, 32)
	for _, c := range []struct {
		name string
		on   bool
	}{{"progress=off", false}, {"progress=on", true}} {
		b.Run(c.name, func(b *testing.B) {
			b.SetBytes(nbytes)
			b.ReportAllocs()
			benchIngest(b, paths, 4, c.on)
		})
	}
}

func ctRecord(id, ts, region, name, extra string) string {
	return `{"eventVersion":"1.10","eventID":"` + id + `","eventTime":"` + ts + `","eventSource":"s3.amazonaws.com","eventName":"` + name +
		`","awsRegion":"` + region + `","recipientAccountId":"111111111111","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/u"},"requestParameters":{"bucketName":"b"` + extra + `}}`
}

// An October file and a December file say nothing about November. Coverage
// is claimed per file and per stream, so a December change's before is
// unknown (coverage gap) rather than taken from October.
func TestCoverageDoesNotBridgeFiles(t *testing.T) {
	dir := t.TempDir()
	oct := filepath.Join(dir, "oct.jsonl")
	dec := filepath.Join(dir, "dec.jsonl")
	_ = os.WriteFile(oct, []byte(ctRecord("c", "2026-10-01T00:00:00Z", "us-east-1", "CreateBucket", "")+"\n"+
		ctRecord("p1", "2026-10-02T00:00:00Z", "us-east-1", "PutBucketPolicy", `,"bucketPolicy":{}`)+"\n"+
		ctRecord("x", "2026-10-15T00:00:00Z", "eu-west-1", "PutBucketTagging", `,"Tagging":{}`)+"\n"+
		ctRecord("y", "2026-10-31T00:00:00Z", "us-east-1", "GetBucketAcl", "")+"\n"), 0o644)
	_ = os.WriteFile(dec, []byte(ctRecord("p2", "2026-12-02T00:00:00Z", "us-east-1", "PutBucketPolicy", `,"bucketPolicy":{}`)+"\n"), 0o644)
	r, m := newRun(t, nil, Options{})
	for _, f := range []string{oct, dec} {
		if err := r.File(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	ivs, _ := m.Coverage(ctx, "o")
	type span struct{ region, from, to string }
	var got []span
	for _, iv := range ivs {
		got = append(got, span{iv.Region, iv.From.Format("01-02"), iv.To.Format("01-02")})
	}
	sort.Slice(got, func(i, j int) bool { return got[i].region+got[i].from < got[j].region+got[j].from })
	want := []span{{"eu-west-1", "10-15", "10-15"}, {"us-east-1", "10-01", "10-31"}, {"us-east-1", "12-02", "12-02"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("coverage %v, want %v", got, want)
	}
	e, err := (&view.Reader{Store: m, Rules: rules.MustDefault()}).Entity(ctx, "o", "arn:aws:s3:::b")
	if err != nil {
		t.Fatal(err)
	}
	for _, rv := range e.Rows {
		if rv.Row.SourceEventID == "p2" {
			if b := rv.Changes[0].Before; b.Known || b.Reason != view.BeforeCoverageGap {
				t.Errorf("December before %+v, want unknown (coverage gap)", b)
			}
		}
	}
}

// A line over the reader's cap is counted as malformed and the run goes on.
func TestOverlongLineCounted(t *testing.T) {
	tel := telemetry.NewIngest(now)
	r, m := newRun(t, tel, Options{})
	in := strings.Repeat("x", 17<<20) + "\n" + ctRecord("c", "2026-10-01T00:00:00Z", "us-east-1", "CreateBucket", "") + "\n"
	if err := r.JSONL(ctx, strings.NewReader(in), "big"); err != nil {
		t.Fatal(err)
	}
	if err := r.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	if tel.RecordsMalformed.Load() != 1 || tel.RowsWritten.Load() != 1 {
		t.Errorf("malformed %d rows %d", tel.RecordsMalformed.Load(), tel.RowsWritten.Load())
	}
	if ivs, _ := m.Coverage(ctx, "o"); len(ivs) != 1 {
		t.Errorf("coverage %+v", ivs)
	}
}

// Ingest with an older rule set leaves events a newer one wrote as they
// are, counts them and warns.
func TestOlderRulesSkipped(t *testing.T) {
	m := store.NewMemory()
	rec := ctRecord("p", "2026-10-02T00:00:00Z", "us-east-1", "PutBucketPolicy", `,"bucketPolicy":{}`)
	ingestWith := func(version string) (*telemetry.Ingest, string) {
		rs := rules.MustDefault()
		cp := *rs
		cp.NormalizerVersion = version
		tel := telemetry.NewIngest(now)
		var logs bytes.Buffer
		r := New(Options{Normalizer: &normalize.Normalizer{Rules: &cp, Org: "o", Mode: timeline.ModeBackfill, Tel: tel},
			Store: m, Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(&logs, nil))})
		if err := r.JSONL(ctx, strings.NewReader(rec), "x"); err != nil {
			t.Fatal(err)
		}
		return tel, logs.String()
	}
	ingestWith("aws.cloudtrail/v5+aaaaaaaaaaaa")
	tel, logs := ingestWith("aws.cloudtrail/v4+bbbbbbbbbbbb")
	if tel.EventsSkippedOlderRules.Load() != 1 || tel.RowsWritten.Load() != 0 || !strings.Contains(logs, "newer rule set") {
		t.Errorf("skipped %d written %d logs %q", tel.EventsSkippedOlderRules.Load(), tel.RowsWritten.Load(), logs)
	}
	rows, _ := m.EntityRows(ctx, "o", "arn:aws:s3:::b")
	if len(rows) != 1 || rows[0].NormalizerVersion != "aws.cloudtrail/v5+aaaaaaaaaaaa" {
		t.Errorf("rows %+v", rows)
	}
}

// Consecutive files of one export join into one claim: the boundary between
// them (here 20 minutes for us-east-1, though the account logged on in
// eu-west-1) is no wider than gaps the files already span inside. The order
// the files are given in does not matter. A file after a boundary wider than
// any gap inside either file is not joined.
func TestCoverageJoinsConsecutiveFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, recs ...string) string {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, []byte(strings.Join(recs, "\n")+"\n"), 0o644)
		return p
	}
	a := write("a.jsonl",
		ctRecord("c", "2026-10-01T09:00:00Z", "us-east-1", "CreateBucket", ""),
		ctRecord("x1", "2026-10-01T09:40:00Z", "eu-west-1", "GetBucketAcl", ""),
		ctRecord("p1", "2026-10-01T09:50:50Z", "us-east-1", "PutBucketPolicy", `,"bucketPolicy":{}`),
		ctRecord("x2", "2026-10-01T10:05:00Z", "eu-west-1", "GetBucketAcl", ""))
	b := write("b.jsonl",
		ctRecord("x3", "2026-10-01T10:05:00Z", "eu-west-1", "GetBucketAcl", ""),
		ctRecord("p2", "2026-10-01T10:09:31Z", "us-east-1", "PutBucketPolicy", `,"bucketPolicy":{}`),
		ctRecord("x4", "2026-10-01T10:30:00Z", "eu-west-1", "GetBucketAcl", ""))
	late := write("late.jsonl",
		ctRecord("p3", "2026-10-03T00:00:00Z", "us-east-1", "PutBucketPolicy", `,"bucketPolicy":{}`))
	for _, order := range [][]string{{a, b, late}, {late, b, a}} {
		tel := telemetry.NewIngest(now)
		r, m := newRun(t, tel, Options{})
		for _, f := range order {
			if err := r.File(ctx, f); err != nil {
				t.Fatal(err)
			}
		}
		if err := r.Finish(ctx); err != nil {
			t.Fatal(err)
		}
		if tel.CoverageInputsJoined.Load() != 1 {
			t.Errorf("%d boundaries joined, want 1", tel.CoverageInputsJoined.Load())
		}
		e, err := (&view.Reader{Store: m, Rules: rules.MustDefault()}).Entity(ctx, "o", "arn:aws:s3:::b")
		if err != nil {
			t.Fatal(err)
		}
		for _, rv := range e.Rows {
			b := rv.Changes
			switch rv.Row.SourceEventID {
			case "p2":
				if len(b) == 0 || !b[0].Before.Known || b[0].Before.From != "p1" {
					t.Errorf("p2 across the joined boundary: %+v", b)
				}
			case "p3":
				if len(b) == 0 || b[0].Before.Reason != view.BeforeCoverageGap {
					t.Errorf("p3 after a real gap: %+v", b)
				}
			}
		}
	}
}

func trailRecord(id, ts, name string) string {
	return `{"eventVersion":"1.10","eventID":"` + id + `","eventTime":"` + ts + `","eventSource":"cloudtrail.amazonaws.com","eventName":"` + name +
		`","awsRegion":"us-east-1","recipientAccountId":"111111111111","userIdentity":{"type":"IAMUser","arn":"arn:aws:iam::111111111111:user/u"},"requestParameters":{"name":"t"}}`
}

// Finish records what the inputs show around each trail stop: the events
// strictly inside the window and the latest event before the trail was
// created. Those are the view's evidence that another trail kept recording.
func TestTrailEvidence(t *testing.T) {
	for _, window := range []bool{false, true} {
		var opt Options
		if window {
			opt.WindowFrom, opt.WindowTo = time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), time.Date(2026, 10, 2, 0, 0, 0, 0, time.UTC)
		}
		tel := &telemetry.Ingest{}
		r, m := newRun(t, tel, opt)
		in := strings.Join([]string{
			ctRecord("a", "2026-10-01T00:00:01Z", "us-east-1", "PutBucketTagging", `,"Tagging":{}`),
			ctRecord("b", "2026-10-01T00:00:02Z", "us-east-1", "PutBucketTagging", `,"Tagging":{}`),
			trailRecord("cr", "2026-10-01T00:00:03Z", "CreateTrail"),
			trailRecord("go", "2026-10-01T00:00:04Z", "StartLogging"),
			trailRecord("stop", "2026-10-01T00:00:05Z", "StopLogging"),
			ctRecord("c", "2026-10-01T00:00:05Z", "us-east-1", "PutBucketTagging", `,"Tagging":{}`),
			ctRecord("d", "2026-10-01T00:00:07Z", "us-east-1", "PutBucketTagging", `,"Tagging":{}`),
			ctRecord("e", "2026-10-01T00:00:08Z", "us-east-1", "PutBucketTagging", `,"Tagging":{}`),
			trailRecord("start", "2026-10-01T00:00:10Z", "StartLogging"),
		}, "\n")
		if err := r.JSONL(ctx, strings.NewReader(in), "f"); err != nil {
			t.Fatal(err)
		}
		if err := r.Finish(ctx); err != nil {
			t.Fatal(err)
		}
		ivs, _ := m.Coverage(ctx, "o")
		var got []string
		for _, iv := range ivs {
			if iv.Status == timeline.CoverageEventsSeen {
				got = append(got, iv.From.Format("05")+"-"+iv.To.Format("05"))
			}
		}
		if want := []string{"07-08", "02-02"}; !slices.Equal(got, want) || tel.TrailEvidence.Load() != 2 {
			t.Errorf("window %v: evidence %v, want %v", window, got, want)
		}
	}
	r, m := newRun(t, nil, Options{})
	r.opt.Store = trailRowsFail{m}
	if err := r.JSONL(ctx, strings.NewReader(trailRecord("stop", "2026-10-01T00:00:05Z", "StopLogging")), "f"); err != nil {
		t.Fatal(err)
	}
	if err := r.Finish(ctx); err == nil {
		t.Error("a store error reading the trails was not returned")
	}
	r, m = newRun(t, nil, Options{})
	if err := r.JSONL(ctx, strings.NewReader(trailRecord("stop", "2026-10-01T00:00:05Z", "StopLogging")+"\n"+
		ctRecord("c", "2026-10-01T00:00:07Z", "us-east-1", "PutBucketTagging", `,"Tagging":{}`)), "f"); err != nil {
		t.Fatal(err)
	}
	r.opt.Store = coverageFails{m}
	if err := r.Finish(ctx); err == nil {
		t.Error("a store error recording evidence was not returned")
	}
}

type trailRowsFail struct{ *store.Memory }

func (trailRowsFail) EntityRows(context.Context, string, string) ([]timeline.Row, error) {
	return nil, errors.New("down")
}

func TestEarlierLater(t *testing.T) {
	a, b := now, now.Add(time.Second)
	if earlier(a, b) != a || earlier(b, a) != a || later(a, b) != b || later(b, a) != b {
		t.Error("earlier/later")
	}
}

// Stream reads unnamed input: JSON lines, a document, and gzip of either,
// detected by its magic bytes rather than a file name.
func TestStreamShapes(t *testing.T) {
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(create + "\n" + policy + "\n"))
	_ = zw.Close()
	var gzDoc bytes.Buffer
	zw = gzip.NewWriter(&gzDoc)
	_, _ = zw.Write([]byte(`{"Records":[` + create + `,` + policy + `]}`))
	_ = zw.Close()
	for _, c := range []struct {
		name     string
		in       []byte
		document bool
	}{
		{"jsonl", []byte(create + "\n" + policy + "\n"), false},
		{"document", []byte(`{"Records":[` + create + `,` + policy + `]}`), true},
		{"gzip jsonl", gz.Bytes(), false},
		{"gzip document", gzDoc.Bytes(), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r, m := newRun(t, nil, Options{})
			if err := r.Stream(ctx, bytes.NewReader(c.in), "stdin", c.document, nil); err != nil {
				t.Fatal(err)
			}
			if err := r.Finish(ctx); err != nil {
				t.Fatal(err)
			}
			rows, _ := m.EntityRows(ctx, "o", "arn:aws:s3:::b")
			if len(rows) != 2 || !strings.HasPrefix(rows[0].RawRef, "stdin#") {
				t.Errorf("rows %+v", rows)
			}
		})
	}
	r, _ := newRun(t, nil, Options{})
	if err := r.Stream(ctx, bytes.NewReader([]byte{0x1f, 0x8b, 0}), "stdin", false, nil); err == nil {
		t.Error("a broken gzip header was accepted")
	}
	if err := r.Stream(ctx, bytes.NewReader(nil), "stdin", false, nil); err != nil {
		t.Errorf("empty input: %v", err)
	}
}

// trigger closes stop the first time it is read: the input after it is cut.
type trigger struct{ stop chan struct{} }

func (t trigger) Read([]byte) (int, error) {
	select {
	case <-t.stop:
	default:
		close(t.stop)
	}
	return 0, nil
}

// A checkpoint claims only up to the newest eventTime minus the grace, and an
// interrupted stream keeps its rows and that claim.
func TestStreamCheckpointsAndInterrupt(t *testing.T) {
	stop := make(chan struct{})
	saves := 0
	tel := telemetry.NewIngest(now)
	r, m := newRun(t, tel, Options{})
	in := io.MultiReader(strings.NewReader(create+"\n"+policy+"\n"), trigger{stop}, strings.NewReader(`{"never":"read"}`+"\n"))
	cp := &Checkpoints{Records: 1, Grace: 2 * time.Minute, Save: func() error { saves++; return nil }, Stop: stop}
	err := r.Stream(ctx, in, "stdin", false, cp)
	if !errors.Is(err, ErrInterrupted) {
		t.Fatalf("err %v, want ErrInterrupted", err)
	}
	// One checkpoint per record, and one more on the interruption.
	if saves != 3 || tel.Checkpoints.Load() != 3 {
		t.Errorf("saves %d, checkpoints %d", saves, tel.Checkpoints.Load())
	}
	if rows, _ := m.EntityRows(ctx, "o", "arn:aws:s3:::b"); len(rows) != 2 {
		t.Errorf("rows kept %d, want 2", len(rows))
	}
	// The newest record is 00:05; with 2 minutes held back only the 00:00
	// stream (us-east-1) is claimed. eu-west-1 at 00:05 is in the grace.
	cov, _ := m.Coverage(ctx, "o")
	if len(cov) != 1 || cov[0].Region != "us-east-1" {
		t.Errorf("coverage %+v", cov)
	}
}

func TestCheckpointSaveErrorAndWindow(t *testing.T) {
	r, _ := newRun(t, nil, Options{})
	boom := errors.New("disk full")
	err := r.Stream(ctx, strings.NewReader(create+"\n"), "stdin", false, &Checkpoints{Records: 1, Save: func() error { return boom }})
	if !errors.Is(err, boom) {
		t.Errorf("save error lost: %v", err)
	}
	// With a window the checkpoint claims nothing: the window is a statement
	// about complete inputs, made at Finish.
	r2, m2 := newRun(t, nil, Options{WindowFrom: now.Add(-time.Hour), WindowTo: now})
	if err := r2.Stream(ctx, strings.NewReader(create+"\n"), "stdin", false, &Checkpoints{Every: time.Nanosecond}); err != nil {
		t.Fatal(err)
	}
	if cov, _ := m2.Coverage(ctx, "o"); len(cov) != 0 {
		t.Errorf("windowed checkpoint claimed %+v", cov)
	}
}

// The batch size changes how often the store is called, never what is
// stored or counted: one event per batch and the default give the same
// telemetry and the same rows.
func TestBatchSizeDoesNotChangeResults(t *testing.T) {
	data := corpusT(t)
	type outcome struct {
		ingest map[string]uint64
		snap   string
	}
	var got []outcome
	for _, size := range []int{1, 7, 0} {
		tel := telemetry.NewIngest(now)
		st := &telemetry.Store{}
		r, m := newRun(t, tel, Options{BatchSize: size, StoreTel: st})
		// Read twice: the second pass is all re-deliveries.
		for range 2 {
			if err := r.JSONL(ctx, bytes.NewReader(data), "corpus"); err != nil {
				t.Fatal(err)
			}
		}
		if err := r.Finish(ctx); err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := m.Save(&buf); err != nil {
			t.Fatal(err)
		}
		s := telemetry.Summarize(telemetry.Run{}, now, "", "", "", tel, nil)
		// Coverage is claimed per account in map order, so the snapshot's
		// coverage lines are compared as a set.
		lines := strings.Split(buf.String(), "\n")
		sort.Strings(lines)
		got = append(got, outcome{s.Ingest, strings.Join(lines, "\n")})
		snap := st.Snapshot()
		if size == 1 && snap["batches"].(uint64) < 100 {
			t.Errorf("batch size 1 made only %v batches", snap["batches"])
		}
		// Every row sent is written or deduplicated (replaced rows are
		// counted in written).
		if snap["batch_rows"].(uint64) != tel.RowsWritten.Load()+tel.RowsDeduplicated.Load() {
			t.Errorf("size %d: batch_rows %v, written %d deduplicated %d", size, snap["batch_rows"], tel.RowsWritten.Load(), tel.RowsDeduplicated.Load())
		}
	}
	for i := 1; i < len(got); i++ {
		if !reflect.DeepEqual(got[i].ingest, got[0].ingest) {
			t.Errorf("counters differ:\n%v\n%v", got[0].ingest, got[i].ingest)
		}
		if got[i].snap != got[0].snap {
			t.Error("stored state differs between batch sizes")
		}
	}
	// The second pass deduplicates every row the first wrote (the corpus
	// repeats a few events, so the first pass deduplicates some too).
	if got[0].ingest["rows_written"] == 0 || got[0].ingest["rows_deduplicated"] < got[0].ingest["rows_written"] {
		t.Errorf("second pass not all deduplicated: %v", got[0].ingest)
	}
}

// corpusFiles splits the corpus into n JSONL files in a temp dir and returns
// their paths in a fixed order, so a run reads the same inputs in the same
// order at any worker count.
func corpusFiles(t *testing.T, n int) []string {
	t.Helper()
	lines := strings.Split(strings.TrimRight(string(corpusT(t)), "\n"), "\n")
	dir := t.TempDir()
	paths := make([]string, n)
	for i := range n {
		var b strings.Builder
		for j := i; j < len(lines); j += n { // round-robin so every file spans the whole window
			b.WriteString(lines[j])
			b.WriteByte('\n')
		}
		p := filepath.Join(dir, fmt.Sprintf("part-%02d.jsonl", i))
		if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		paths[i] = p
	}
	return paths
}

// ingestFiles ingests the files through the real Consumer at the given worker
// count and returns the stored snapshot (coverage lines sorted, so map order
// does not matter) and the ingest counters.
func ingestFiles(t *testing.T, paths []string, workers int) (string, map[string]uint64) {
	t.Helper()
	tel := telemetry.NewIngest(now)
	st := &telemetry.Store{}
	m := store.NewMemory()
	r := New(Options{Normalizer: &normalize.Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill, Tel: tel},
		Store: store.Instrumented(m, st), Now: func() time.Time { return now }, StoreTel: st, Workers: workers})
	src, err := source.Paths(paths, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := src.Read(ctx, r.Consumer(nil)); err != nil {
		t.Fatalf("workers=%d: read: %v", workers, err)
	}
	if err := r.Finish(ctx); err != nil {
		t.Fatalf("workers=%d: finish: %v", workers, err)
	}
	var buf bytes.Buffer
	if err := m.Save(&buf); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(buf.String(), "\n")
	sort.Strings(lines)
	s := telemetry.Summarize(telemetry.Run{}, now, "", "", "", tel, nil)
	return strings.Join(lines, "\n"), s.Ingest
}

// skipReadOnly drops only read-only records the rule set has no rule for, and
// never STS or IAM Identity Center sources, whose AssumeRole-shaped calls can
// store a session even when marked readOnly.
func TestSkipReadOnlyPolicy(t *testing.T) {
	rs := rules.MustDefault()
	skip := skipReadOnly(rs)
	if !skip(true, "s3.amazonaws.com", "GetBucketPolicy") {
		t.Error("a read-only call with no rule was not skipped")
	}
	if skip(false, "s3.amazonaws.com", "GetBucketPolicy") {
		t.Error("a call not marked readOnly was skipped")
	}
	if skip(true, "s3.amazonaws.com", "PutBucketPolicy") {
		t.Error("a call with a rule was skipped")
	}
	if skip(true, "sts.amazonaws.com", "AssumeRole") {
		t.Error("an STS AssumeRole call was skipped; it can issue a session")
	}
	if skip(true, "sso.amazonaws.com", "Federate") {
		t.Error("an SSO sign-in call was skipped; it can issue a session")
	}
}

// A parse worker sends parsed events to the single writer while its file is
// still being read: with a batch smaller than the input, the first batch is
// stored before the input's end is reached, instead of the worker holding the
// whole file's events in memory.
func TestWorkersStreamBeforeFileEnds(t *testing.T) {
	pr, pw := io.Pipe()
	tel := telemetry.NewIngest(now)
	m := store.NewMemory()
	r := New(Options{Normalizer: &normalize.Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill, Tel: tel},
		Store: m, Now: func() time.Time { return now }, Workers: 2, BatchSize: 2})
	in := source.Input{Ref: "piped.jsonl", Format: source.JSONL, Compression: source.Plain,
		Open: func() (io.ReadCloser, error) { return pr, nil }}
	if err := r.Consumer(nil).Input(ctx, in); err != nil {
		t.Fatal(err)
	}
	rec := func(i int) string {
		return ctRecord(fmt.Sprintf("s%d", i), fmt.Sprintf("2026-10-01T00:%02d:00Z", i), "us-east-1", "PutBucketPolicy", `,"bucketPolicy":{}`)
	}
	go func() {
		_, _ = io.WriteString(pw, rec(0)+"\n"+rec(1)+"\n")
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		rows, err := m.EntityRows(ctx, "o", "arn:aws:s3:::b")
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("worker did not stream events to the writer before the file ended; rows=%d", len(rows))
		}
		time.Sleep(5 * time.Millisecond)
	}
	if _, err := io.WriteString(pw, rec(2)+"\n"); err != nil {
		t.Fatal(err)
	}
	_ = pw.Close()
	if err := r.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	rows, err := m.EntityRows(ctx, "o", "arn:aws:s3:::b")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Errorf("rows %d, want 3", len(rows))
	}
}

// The store is byte-for-byte identical however many workers parse the files:
// the single writer serializes writes in input order, so no file-completion
// race can change what is stored or counted. This is the determinism gate for
// the parallel ingest.
func TestWorkersDoNotChangeResults(t *testing.T) {
	paths := corpusFiles(t, 8)
	wantSnap, wantIngest := ingestFiles(t, paths, 1)
	for _, w := range []int{2, 4, 8, 16} {
		snap, ingest := ingestFiles(t, paths, w)
		if snap != wantSnap {
			t.Errorf("workers=%d stored a different result than workers=1", w)
		}
		if !reflect.DeepEqual(ingest, wantIngest) {
			t.Errorf("workers=%d counters differ:\nworkers=1 %v\nworkers=%d %v", w, wantIngest, w, ingest)
		}
	}
	// A non-trivial run: the files hold rows, and some were written.
	if wantIngest["rows_written"] == 0 {
		t.Fatalf("no rows written; the determinism check is vacuous: %v", wantIngest)
	}
}

// ingestFilesBatch is ingestFiles with a batch size and tolerance for a run
// that fails: it returns the stored snapshot, the ingest counters and the
// run's error (nil when it read cleanly) instead of failing the test, so a
// caller can compare what a failed run left behind.
func ingestFilesBatch(t *testing.T, paths []string, workers, batch int) (string, map[string]uint64, error) {
	t.Helper()
	tel := telemetry.NewIngest(now)
	st := &telemetry.Store{}
	m := store.NewMemory()
	r := New(Options{Normalizer: &normalize.Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill, Tel: tel},
		Store: store.Instrumented(m, st), Now: func() time.Time { return now }, StoreTel: st, Workers: workers, BatchSize: batch})
	src, err := source.Paths(paths, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	// Mirror the CLI: on a read error the source returns it and Finish is not
	// called; otherwise Finish runs (and, for the parallel path, drains and
	// reports the error there).
	runErr := src.Read(ctx, r.Consumer(nil))
	if runErr == nil {
		runErr = r.Finish(ctx)
	}
	var buf bytes.Buffer
	if err := m.Save(&buf); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(buf.String(), "\n")
	sort.Strings(lines)
	s := telemetry.Summarize(telemetry.Run{}, now, "", "", "", tel, nil)
	return strings.Join(lines, "\n"), s.Ingest, runErr
}

// truncatedGzip writes recs as gzipped JSON lines with the 8-byte trailer cut
// off, so a reader decodes every line and then fails: a valid prefix followed
// by a read error, deterministically at the same point every time.
func truncatedGzip(t *testing.T, path string, recs []string) {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	for _, r := range recs {
		if _, err := zw.Write([]byte(r + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	b := buf.Bytes()
	if err := os.WriteFile(path, b[:len(b)-8], 0o644); err != nil {
		t.Fatal(err)
	}
}

// A file that fails to read after a valid prefix longer than one batch stores
// the same rows at any worker count: the single writer commits that prefix's
// full batches, in input order, and drops only the unflushed remainder,
// exactly as a sequential run's already-flushed batches do. Without that, the
// parallel path would drop the whole file and diverge from workers=1.
func TestWorkersCommitPrefixOnFileError(t *testing.T) {
	const batch = 3
	dir := t.TempDir()
	write := func(name string, recs ...string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(strings.Join(recs, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Distinct event ids and minutes make each record its own change, so the
	// committed prefix is visible as its own rows rather than replacing one.
	policyRec := func(id string, minute int) string {
		ts := fmt.Sprintf("2026-10-01T00:%02d:00Z", minute)
		return ctRecord(id, ts, "us-east-1", "PutBucketPolicy", `,"bucketPolicy":{}`)
	}
	g1 := write("g1.jsonl", policyRec("g1a", 1), policyRec("g1b", 2))
	g2 := write("g2.jsonl", policyRec("g2a", 3), policyRec("g2b", 4))
	// The bad file is last so no later input is read: at every worker count
	// the same inputs are parsed, so counters match too. Seven valid records
	// with a batch of three: two full batches (six) are committed and the
	// seventh, still pending, is dropped when the read fails.
	var badRecs []string
	for i := range 7 {
		badRecs = append(badRecs, policyRec(fmt.Sprintf("bad%d", i), 10+i))
	}
	bad := filepath.Join(dir, "bad.jsonl.gz")
	truncatedGzip(t, bad, badRecs)
	paths := []string{g1, g2, bad}

	wantSnap, wantIngest, wantErr := ingestFilesBatch(t, paths, 1, batch)
	if wantErr == nil {
		t.Fatal("the truncated file did not make the run fail; the test is not exercising the error path")
	}
	// The committed prefix is real: more rows than the two good files alone.
	goodSnap, goodIngest, err := ingestFilesBatch(t, []string{g1, g2}, 1, batch)
	if err != nil {
		t.Fatal(err)
	}
	if wantIngest["rows_written"] <= goodIngest["rows_written"] || wantSnap == goodSnap {
		t.Fatalf("the failed file committed no prefix: with-bad rows_written %d, good-only %d",
			wantIngest["rows_written"], goodIngest["rows_written"])
	}
	for _, w := range []int{2, 4, 8} {
		snap, ingest, runErr := ingestFilesBatch(t, paths, w, batch)
		if runErr == nil {
			t.Errorf("workers=%d: the run did not report the read error", w)
		}
		if snap != wantSnap {
			t.Errorf("workers=%d stored a different result than workers=1 after a mid-file error", w)
		}
		if !reflect.DeepEqual(ingest, wantIngest) {
			t.Errorf("workers=%d counters differ:\nworkers=1 %v\nworkers=%d %v", w, wantIngest, w, ingest)
		}
	}
}

// When an early file fails, the telemetry counters are the same at any worker
// count: only the files a sequential run would have read (it stops at the
// first failure) are counted, never the later files the workers raced ahead to
// parse. Each file counts into its own telemetry; the single writer folds it
// into the run's in input order and stops at the first failure. Without that,
// the read-ahead files' records would show up in the counters only at a higher
// worker count.
func TestWorkersTelemetryStopsAtFailure(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, recs ...string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(strings.Join(recs, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// The failing file is first; a sequential run reads it and stops, so none
	// of the later files' records are counted.
	var badRecs []string
	for i := range 5 {
		badRecs = append(badRecs, ctRecord(fmt.Sprintf("b%d", i), "2026-10-01T00:00:00Z", "us-east-1", "PutBucketPolicy", `,"bucketPolicy":{}`))
	}
	bad := filepath.Join(dir, "a-bad.jsonl.gz")
	truncatedGzip(t, bad, badRecs)
	// Later files carry a mix the workers would count into the shared totals if
	// telemetry were not per-file: changes, a read, an unlisted call, a record
	// from another source and a malformed line.
	paths := []string{bad}
	for i := range 6 {
		paths = append(paths, write(fmt.Sprintf("z%d.jsonl", i),
			ctRecord(fmt.Sprintf("c%d", i), "2026-10-02T00:00:00Z", "us-east-1", "CreateBucket", ""),
			ctRecord(fmt.Sprintf("r%d", i), "2026-10-02T00:01:00Z", "us-east-1", "GetBucketAcl", ""),
			ctRecord(fmt.Sprintf("u%d", i), "2026-10-02T00:02:00Z", "us-east-1", "FrobBucket", ""),
			`{"uuid":"not-cloudtrail"}`, "{bad json"))
	}

	wantSnap, wantIngest, wantErr := ingestFilesBatch(t, paths, 1, 500)
	if wantErr == nil {
		t.Fatal("the truncated first file did not make the run fail")
	}
	// Sanity: the later files really would add records if they were counted.
	if _, laterIngest, err := ingestFilesBatch(t, paths[1:], 1, 500); err != nil {
		t.Fatal(err)
	} else if laterIngest["records_read"] == 0 {
		t.Fatal("the later files carry no records; the test cannot detect read-ahead counting")
	}
	for _, w := range []int{2, 4, 8} {
		snap, ingest, runErr := ingestFilesBatch(t, paths, w, 500)
		if runErr == nil {
			t.Errorf("workers=%d: the run did not report the read error", w)
		}
		if snap != wantSnap {
			t.Errorf("workers=%d stored a different result than workers=1", w)
		}
		if !reflect.DeepEqual(ingest, wantIngest) {
			t.Errorf("workers=%d telemetry counts the files read ahead past the failure:\nworkers=1 %v\nworkers=%d %v", w, wantIngest, w, ingest)
		}
	}
}

func corpusT(t *testing.T) []byte {
	t.Helper()
	f, err := os.Open("../../testdata/corpus/aws-2000.jsonl.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Events still pending when an input fails part-way are dropped with it,
// as before batching; the store sees nothing of that input.
func TestFailedInputDropsPending(t *testing.T) {
	r, m := newRun(t, nil, Options{})
	err := r.JSONL(ctx, io.MultiReader(strings.NewReader(create+"\n"), iotestErr{}), "x")
	if err == nil {
		t.Fatal("read error not returned")
	}
	if subs, _ := m.Subjects(ctx, "o"); len(subs) != 0 {
		t.Errorf("rows of a failed input stored: %v", subs)
	}
	if err := r.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	if subs, _ := m.Subjects(ctx, "o"); len(subs) != 0 {
		t.Errorf("pending rows of a failed input stored at Finish: %v", subs)
	}
}

type iotestErr struct{}

func (iotestErr) Read([]byte) (int, error) { return 0, errors.New("disk gone") }

// A failed batch returns the event's error through the run.
func TestBatchErrorNamesEvent(t *testing.T) {
	r, _ := newRun(t, nil, Options{})
	r.opt.Store = namedFail{store.NewMemory()}
	err := r.JSONL(ctx, strings.NewReader(create+"\n"), "x")
	if err == nil || !strings.Contains(err.Error(), "event e-1") {
		t.Errorf("error %v, want one naming event e-1", err)
	}
}

type namedFail struct{ *store.Memory }

func (namedFail) ReplaceEvents(_ context.Context, b []store.EventBatch) ([]store.Result, error) {
	return nil, &store.EventError{EventID: b[0].Key.EventID, Err: errors.New("down")}
}

// orderStore records every ReplaceEvents call, checks that no two overlap,
// and fails call failAt (1-based; 0 never fails).
type orderStore struct {
	*store.Memory
	mu      sync.Mutex
	active  atomic.Int32
	calls   int
	failAt  int
	keys    []string
	overlap bool
}

func (s *orderStore) ReplaceEvents(ctx context.Context, b []store.EventBatch) ([]store.Result, error) {
	if s.active.Add(1) != 1 {
		s.overlap = true
	}
	defer s.active.Add(-1)
	s.mu.Lock()
	s.calls++
	n := s.calls
	s.mu.Unlock()
	if n == s.failAt {
		return nil, errors.New("down")
	}
	for i := range b {
		s.keys = append(s.keys, b[i].Key.EventID)
	}
	return s.Memory.ReplaceEvents(ctx, b)
}

// A batch is written while the next is read (flushAsync), but batches still
// reach the store one at a time and in read order, and after a failed batch
// nothing more is written: the read stops at the next full batch with the
// store's error, as when every flush waited.
func TestFlushOverlapKeepsOrderAndStopsOnError(t *testing.T) {
	data := corpusT(t)
	n := &normalize.Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill}
	run := func(size, failAt int) (*orderStore, error) {
		s := &orderStore{Memory: store.NewMemory(), failAt: failAt}
		r := New(Options{Normalizer: n, Store: s, Now: func() time.Time { return now }, BatchSize: size})
		err := r.JSONL(ctx, bytes.NewReader(data), "corpus")
		if err == nil {
			err = r.Finish(ctx)
		}
		return s, err
	}
	whole, err := run(1<<30, 0)
	if err != nil {
		t.Fatal(err)
	}
	small, err := run(3, 0)
	if err != nil {
		t.Fatal(err)
	}
	if small.overlap {
		t.Error("two ReplaceEvents calls ran at once")
	}
	if small.calls < 10 || !slices.Equal(small.keys, whole.keys) {
		t.Errorf("batches of 3: %d calls, events in a different order than one batch", small.calls)
	}
	failed, err := run(3, 4)
	if err == nil || !strings.Contains(err.Error(), "down") {
		t.Fatalf("failed batch: err %v", err)
	}
	if failed.calls != 4 {
		t.Errorf("after the 4th batch failed, %d calls were made", failed.calls)
	}
	if want := small.keys[:len(failed.keys)]; !slices.Equal(failed.keys, want) {
		t.Error("batches before the failure differ")
	}
}

// slowStore holds ReplaceEvents until release is closed, then marks it
// finished.
type slowStore struct {
	*store.Memory
	release  chan struct{}
	finished atomic.Bool
}

func (s *slowStore) ReplaceEvents(ctx context.Context, b []store.EventBatch) ([]store.Result, error) {
	<-s.release
	time.Sleep(10 * time.Millisecond)
	res, err := s.Memory.ReplaceEvents(ctx, b)
	s.finished.Store(true)
	return res, err
}

// An input that fails part-way returns only once the batch in flight is
// written, so nothing writes to the store after the run has returned.
func TestReadErrorWaitsForBatchInFlight(t *testing.T) {
	s := &slowStore{Memory: store.NewMemory(), release: make(chan struct{})}
	n := &normalize.Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill}
	r := New(Options{Normalizer: n, Store: s, Now: func() time.Time { return now }, BatchSize: 1})
	readErr := errors.New("read failed")
	in := io.MultiReader(strings.NewReader(create+"\n"), iotest.ErrReader(readErr))
	done := make(chan error, 1)
	go func() { done <- r.JSONL(ctx, in, "x") }()
	select {
	case err := <-done:
		t.Fatalf("returned with the batch still held: %v", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(s.release)
	if err := <-done; !errors.Is(err, readErr) {
		t.Fatalf("err %v, want the read error", err)
	}
	if !s.finished.Load() {
		t.Error("JSONL returned before the batch in flight was written")
	}
}

// ingestFilesSkip ingests paths with --skip-damaged (Options.SkipDamaged) at
// the given worker count and batch size. It returns the stored snapshot (sorted
// so map order does not matter), the ingest counters, the skipped inputs' refs
// (sorted), the regions coverage was claimed for (sorted), and the run error,
// which is nil when every damaged file was skipped cleanly.
func ingestFilesSkip(t *testing.T, paths []string, workers, batch int) (snap string, ingest map[string]uint64, skipped, covRegions []string, err error) {
	t.Helper()
	tel := telemetry.NewIngest(now)
	st := &telemetry.Store{}
	m := store.NewMemory()
	r := New(Options{Normalizer: &normalize.Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill, Tel: tel},
		Store: store.Instrumented(m, st), Now: func() time.Time { return now }, StoreTel: st, Workers: workers, BatchSize: batch, SkipDamaged: true})
	src, serr := source.Paths(paths, nil, false)
	if serr != nil {
		t.Fatal(serr)
	}
	err = src.Read(ctx, r.Consumer(nil))
	if err == nil {
		err = r.Finish(ctx)
	}
	for _, s := range r.Skipped() {
		skipped = append(skipped, s.Ref)
	}
	sort.Strings(skipped)
	cov, cerr := m.Coverage(ctx, "o")
	if cerr != nil {
		t.Fatal(cerr)
	}
	seen := map[string]bool{}
	for _, iv := range cov {
		seen[iv.Region] = true
	}
	for reg := range seen {
		covRegions = append(covRegions, reg)
	}
	sort.Strings(covRegions)
	var buf bytes.Buffer
	if serr := m.Save(&buf); serr != nil {
		t.Fatal(serr)
	}
	lines := strings.Split(buf.String(), "\n")
	sort.Strings(lines)
	s := telemetry.Summarize(telemetry.Run{}, now, "", "", "", tel, nil)
	return strings.Join(lines, "\n"), s.Ingest, skipped, covRegions, err
}

// --skip-damaged reads past a damaged file instead of stopping: a file after it
// is still ingested, the damaged file is recorded as skipped, and its span is
// never claimed as coverage even though the valid prefix it had already written
// stays in the store. The whole outcome is identical at any worker count: the
// single writer skips in input order, so no file-completion race can change what
// is stored, counted, skipped, or covered.
func TestSkipDamagedContinuesAndIsDeterministic(t *testing.T) {
	const batch = 2 // small, so the damaged file flushes a prefix before it fails
	dir := t.TempDir()
	write := func(name string, recs ...string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(strings.Join(recs, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	rec := func(id, region, name string, minute int) string {
		return ctRecord(id, fmt.Sprintf("2026-10-01T00:%02d:00Z", minute), region, name, "")
	}
	// The good files are us-east-1; the damaged file's records are eu-west-1, so
	// coverage for eu-west-1 would appear only if the damaged file were wrongly
	// claimed. good2 is after the damaged file: without skipping it is never read.
	good1 := write("a-good.jsonl", rec("a1", "us-east-1", "CreateBucket", 1), rec("a2", "us-east-1", "PutBucketPolicy", 2))
	var badRecs []string
	for i := range 5 {
		badRecs = append(badRecs, rec(fmt.Sprintf("b%d", i), "eu-west-1", "CreateBucket", 10+i))
	}
	bad := filepath.Join(dir, "b-bad.jsonl.gz")
	truncatedGzip(t, bad, badRecs)
	good2 := write("c-good.jsonl", rec("c1", "us-east-1", "CreateBucket", 30), rec("c2", "us-east-1", "PutBucketPolicy", 31))
	paths := []string{good1, bad, good2}

	wantSnap, wantIngest, wantSkipped, wantCov, err := ingestFilesSkip(t, paths, 1, batch)
	if err != nil {
		t.Fatalf("a skip run should not return an error, got %v", err)
	}
	if len(wantSkipped) != 1 || wantSkipped[0] != bad {
		t.Fatalf("skipped = %v, want [%s]", wantSkipped, bad)
	}
	if wantIngest["files_skipped"] != 1 {
		t.Fatalf("files_skipped = %d, want 1", wantIngest["files_skipped"])
	}
	// The damaged file's span is not claimed, though its prefix rows are stored.
	if slices.Contains(wantCov, "eu-west-1") {
		t.Fatalf("coverage was claimed for the damaged file's region eu-west-1: %v", wantCov)
	}
	if !slices.Contains(wantCov, "us-east-1") {
		t.Fatalf("coverage was not claimed for the good files' region: %v", wantCov)
	}
	if !strings.Contains(wantSnap, "eu-west-1") {
		t.Fatal("the damaged file's valid prefix was not stored; the no-coverage check is weaker than intended")
	}
	// Prove the later file was reached: [good1, bad] alone stores less.
	beforeSnap, _, _, _, err := ingestFilesSkip(t, []string{good1, bad}, 1, batch)
	if err != nil {
		t.Fatal(err)
	}
	if wantSnap == beforeSnap {
		t.Fatal("skipping the damaged file did not let the later file be read")
	}
	for _, w := range []int{2, 4, 8, 16} {
		snap, ingest, skipped, cov, err := ingestFilesSkip(t, paths, w, batch)
		if err != nil {
			t.Errorf("workers=%d: %v", w, err)
		}
		if snap != wantSnap {
			t.Errorf("workers=%d stored a different result than workers=1", w)
		}
		if !reflect.DeepEqual(ingest, wantIngest) {
			t.Errorf("workers=%d counters differ:\nworkers=1 %v\nworkers=%d %v", w, wantIngest, w, ingest)
		}
		if !reflect.DeepEqual(skipped, wantSkipped) {
			t.Errorf("workers=%d skipped set differs: %v vs %v", w, skipped, wantSkipped)
		}
		if !reflect.DeepEqual(cov, wantCov) {
			t.Errorf("workers=%d coverage regions differ: %v vs %v", w, cov, wantCov)
		}
	}
}

// Without --skip-damaged a damaged file stops the run, and the error names the
// file so the operator knows which input to look at. This holds for a file that
// will not open, one that will not decode, and the sequential and parallel
// paths alike.
func TestDamagedInputNamesFile(t *testing.T) {
	dir := t.TempDir()
	trunc := filepath.Join(dir, "truncated.jsonl.gz")
	truncatedGzip(t, trunc, []string{ctRecord("d1", "2026-10-01T00:00:00Z", "us-east-1", "CreateBucket", "")})
	missing := filepath.Join(dir, "does-not-exist.jsonl")
	for _, workers := range []int{1, 4} {
		for _, p := range []string{trunc, missing} {
			tel := telemetry.NewIngest(now)
			r, _ := newRun(t, tel, Options{Workers: workers})
			src, err := source.Paths([]string{p}, nil, false)
			if err != nil {
				t.Fatal(err)
			}
			err = src.Read(ctx, r.Consumer(nil))
			if err == nil {
				err = r.Finish(ctx)
			}
			if err == nil {
				t.Fatalf("workers=%d %s: a damaged input was accepted", workers, p)
			}
			if !strings.Contains(err.Error(), filepath.Base(p)) {
				t.Errorf("workers=%d %s: error %q does not name the file", workers, p, err)
			}
			var dmg *DamagedInputError
			if !errors.As(err, &dmg) {
				t.Errorf("workers=%d %s: error %v is not a DamagedInputError", workers, p, err)
			}
			if tel.FilesSkipped.Load() != 0 {
				t.Errorf("workers=%d %s: a file was skipped without --skip-damaged", workers, p)
			}
		}
	}
}

// --skip-damaged skips only a damaged file. A store error is never the file's
// fault, so it stops the run even with the flag set: the data could not be
// written, and skipping would hide that. (A context cancellation is likewise
// never skipped; it surfaces as the context error, not a DamagedInputError.)
func TestSkipDamagedDoesNotSwallowStoreError(t *testing.T) {
	for _, workers := range []int{1, 4} {
		m := store.NewMemory()
		r := New(Options{Normalizer: &normalize.Normalizer{Rules: rules.MustDefault(), Org: "o", Mode: timeline.ModeBackfill},
			Store: failStore{m}, Now: func() time.Time { return now }, BatchSize: 1, SkipDamaged: true, Workers: workers})
		dir := t.TempDir()
		p := filepath.Join(dir, "good.jsonl")
		if err := os.WriteFile(p, []byte(create+"\n"+policy+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		src, err := source.Paths([]string{p}, nil, false)
		if err != nil {
			t.Fatal(err)
		}
		err = src.Read(ctx, r.Consumer(nil))
		if err == nil {
			err = r.Finish(ctx)
		}
		if err == nil {
			t.Fatalf("workers=%d: a store error was swallowed by --skip-damaged", workers)
		}
		var dmg *DamagedInputError
		if errors.As(err, &dmg) {
			t.Errorf("workers=%d: a store error was classified as damage: %v", workers, err)
		}
		if len(r.Skipped()) != 0 {
			t.Errorf("workers=%d: a store error was recorded as a skipped file: %v", workers, r.Skipped())
		}
	}
}

// readFault is the crux of damaged-file handling: it must call a reader's own
// failure damage, and never mistake a context or store error (which the step
// callback tags as a stepFault) or an interrupt for damage.
func TestReadFaultClassify(t *testing.T) {
	store := errors.New("store down")
	// step tags a callback error so readFault can tell it from reader damage.
	tagged := step(func() error { return store })
	if tagged == nil || !errors.Is(tagged, store) {
		t.Fatalf("step did not tag and preserve the callback error: %v", tagged)
	}
	if step(func() error { return nil }) != nil {
		t.Error("step tagged a nil callback error")
	}
	cases := []struct {
		name string
		in   error
		want func(error) bool
	}{
		{"nil", nil, func(e error) bool { return e == nil }},
		{"callback store error is not damage", tagged, func(e error) bool {
			var d *DamagedInputError
			return errors.Is(e, store) && !errors.As(e, &d)
		}},
		{"wrapped callback error is not damage", fmt.Errorf("cloudtrail: reading line 3: %w", tagged), func(e error) bool {
			var d *DamagedInputError
			return errors.Is(e, store) && !errors.As(e, &d)
		}},
		{"interrupt is not damage", fmt.Errorf("cloudtrail: %w", ErrInterrupted), func(e error) bool {
			var d *DamagedInputError
			return errors.Is(e, ErrInterrupted) && !errors.As(e, &d)
		}},
		{"context cancel is not damage", fmt.Errorf("cloudtrail: %w", context.Canceled), func(e error) bool {
			var d *DamagedInputError
			return errors.Is(e, context.Canceled) && !errors.As(e, &d)
		}},
		{"reader failure is damage naming the file", errors.New("cloudtrail: unexpected EOF"), func(e error) bool {
			var d *DamagedInputError
			return errors.As(e, &d) && d.Ref == "file.jsonl.gz" && strings.Contains(e.Error(), "file.jsonl.gz")
		}},
	}
	for _, c := range cases {
		if got := readFault("file.jsonl.gz", c.in); !c.want(got) {
			t.Errorf("%s: readFault returned %v", c.name, got)
		}
	}
}
