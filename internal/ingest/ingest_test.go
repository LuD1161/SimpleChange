package ingest

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/normalize"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
	"github.com/LuD1161/SimpleChange/internal/timeline"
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
	if len(cov) != 2 { // two regions, one class each, one span
		t.Fatalf("coverage %+v", cov)
	}
	for _, iv := range cov {
		if !iv.From.Equal(time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)) || !iv.To.Equal(time.Date(2026, 10, 25, 0, 5, 0, 0, time.UTC)) || iv.Status != timeline.CoverageBackfilled {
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
	_ = r2.JSONL(ctx, strings.NewReader(create), "x")
	if err := r2.Finish(ctx); err == nil {
		t.Error("coverage error not returned")
	}
}

type failStore struct{ *store.Memory }

func (failStore) ReplaceEvent(context.Context, timeline.EventKey, []timeline.Row) (store.Result, error) {
	return store.Result{}, errors.New("down")
}

func (failStore) AddCoverage(context.Context, string, timeline.Interval) error {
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
				if mode == "telemetry=on" {
					tel = telemetry.NewIngest(now)
				}
				r := New(Options{Normalizer: &normalize.Normalizer{Rules: rs, Org: "o", Mode: timeline.ModeBackfill, Tel: tel}, Store: store.NewMemory()})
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
