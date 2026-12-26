package source_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/source"
	"github.com/LuD1161/SimpleChange/internal/source/sourcetest"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
)

// body lays recs out as JSON lines, or as a {"Records":[...]} document,
// with one malformed entry in the middle when asked, gzipped when asked.
func body(t *testing.T, recs []sourcetest.Rec, document bool, opt sourcetest.Options) ([]byte, []string) {
	t.Helper()
	var entries [][]byte
	var want []string
	for i, r := range recs {
		if opt.Malformed && i == len(recs)/2 {
			if document {
				entries = append(entries, []byte(`{"not":"a record"}`))
			} else {
				entries = append(entries, []byte(`{"eventID": broken`))
			}
		}
		entries = append(entries, r.Raw())
		want = append(want, r.ID)
	}
	var b []byte
	if document {
		b = append([]byte(`{"Records":[`), bytes.Join(entries, []byte(","))...)
		b = append(b, "]}"...)
	} else if len(entries) > 0 {
		b = append(bytes.Join(entries, []byte("\n")), '\n')
	}
	if opt.Gzip {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		if _, err := zw.Write(b); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		b = buf.Bytes()
	}
	return b, want
}

func name(base string, document bool, opt sourcetest.Options) string {
	n := base + ".jsonl"
	if document {
		n = base + ".json"
	}
	if opt.Gzip {
		n += ".gz"
	}
	return n
}

func fileFixture(document bool) sourcetest.Fixture {
	return sourcetest.Fixture{Records: 7, Gzip: true,
		New: func(t *testing.T, recs []sourcetest.Rec, opt sourcetest.Options) (source.Source, []string) {
			b, want := body(t, recs, document, opt)
			path := filepath.Join(t.TempDir(), name("in", document, opt))
			if err := os.WriteFile(path, b, 0o600); err != nil {
				t.Fatal(err)
			}
			return source.File(path), want
		}}
}

func TestFileConformance(t *testing.T) {
	t.Run("JSONL", func(t *testing.T) { sourcetest.Run(t, fileFixture(false)) })
	t.Run("Document", func(t *testing.T) { sourcetest.Run(t, fileFixture(true)) })
}

// TestDirConformance splits the records over files in nested directories
// whose sorted paths keep the records' order, beside files the directory
// source must skip.
func TestDirConformance(t *testing.T) {
	sourcetest.Run(t, sourcetest.Fixture{Records: 9, Gzip: true,
		New: func(t *testing.T, recs []sourcetest.Rec, opt sourcetest.Options) (source.Source, []string) {
			dir := t.TempDir()
			write := func(rel string, b []byte) {
				p := filepath.Join(dir, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, b, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			var want []string
			for i := 0; i < 3; i++ {
				part := recs[min(i*len(recs)/3, len(recs)):min((i+1)*len(recs)/3, len(recs))]
				o := opt
				o.Malformed = opt.Malformed && i == 1
				b, w := body(t, part, i == 2, o)
				write(fmt.Sprintf("AWSLogs/d%d/%s", i, name("part", i == 2, o)), b)
				want = append(want, w...)
			}
			write("AWSLogs/.hidden/x.jsonl", recs0(t))
			write("AWSLogs/CloudTrail-Digest/x.json.gz", []byte("digest"))
			write("AWSLogs/notes.txt", []byte("not an input"))
			s, err := source.Dir(dir)
			if err != nil {
				t.Fatal(err)
			}
			return s, want
		}})
}

// recs0 is a record the directory source must never read.
func recs0(t *testing.T) []byte {
	t.Helper()
	return append(sourcetest.Rec{ID: "skipped"}.Raw(), '\n')
}

func TestStdinConformance(t *testing.T) {
	for _, document := range []bool{false, true} {
		t.Run(fmt.Sprint("document=", document), func(t *testing.T) {
			sourcetest.Run(t, sourcetest.Fixture{Records: 6, Gzip: true,
				New: func(t *testing.T, recs []sourcetest.Rec, opt sourcetest.Options) (source.Source, []string) {
					b, want := body(t, recs, document, opt)
					return source.Stdin(bytes.NewReader(b), document), want
				}})
		})
	}
}

func TestDirWithNoInputsFailsWhenListed(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Dir(dir); err == nil || !strings.Contains(err.Error(), "no .json") {
		t.Fatalf("err = %v, want a no-inputs error", err)
	}
	if _, err := source.Paths([]string{dir}, nil, false); err == nil {
		t.Fatal("Paths accepted a directory with no inputs")
	}
}

func TestMissingFileFailsWhenRead(t *testing.T) {
	m, err := source.Paths([]string{filepath.Join(t.TempDir(), "gone.jsonl")}, nil, false)
	if err != nil {
		t.Fatalf("Paths failed before reading: %v", err)
	}
	if err := m.Read(context.Background(), sourcetest.NewRecorder()); err == nil {
		t.Fatal("reading a missing file succeeded")
	}
}

func TestBadGzipHeader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "in.jsonl.gz")
	if err := os.WriteFile(path, []byte("not gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := source.File(path).Read(context.Background(), sourcetest.NewRecorder()); err == nil {
		t.Fatal("a .gz file with no gzip header read without error")
	}
}

// TestCounted checks the per-source counters: each part of a Multi under
// its own name, bytes as stored, and batches with their records.
func TestCounted(t *testing.T) {
	dir := t.TempDir()
	recs := sourcetest.Recs("c", 4, time.Date(2026, 6, 10, 0, 0, 0, 0, time.UTC))
	plain, _ := body(t, recs, false, sourcetest.Options{})
	zipped, _ := body(t, recs, false, sourcetest.Options{Gzip: true})
	if err := os.WriteFile(filepath.Join(dir, "a.jsonl"), plain, 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "b.jsonl.gz"), zipped, 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := source.Paths([]string{filepath.Join(dir, "a.jsonl"), sub, "-"}, bytes.NewReader(plain), false)
	if err != nil {
		t.Fatal(err)
	}
	tel := &telemetry.Sources{}
	r := sourcetest.NewRecorder()
	if err := source.Counted(m, tel).Read(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if got := len(r.IDs()); got != 12 {
		t.Fatalf("read %d records, want 12", got)
	}
	snap := tel.Snapshot()
	for name, want := range map[string]map[string]uint64{
		"file":  {"inputs": 1, "bytes": uint64(len(plain))},
		"dir":   {"inputs": 1, "bytes": uint64(len(zipped))},
		"stdin": {"inputs": 1, "bytes": uint64(len(plain))},
	} {
		for k, v := range want {
			if snap[name][k] != v {
				t.Errorf("%s.%s = %d, want %d (%v)", name, k, snap[name][k], v, snap)
			}
		}
	}

	tel = &telemetry.Sources{}
	b := source.Batch{Scope: "s", Records: [][]byte{recs[0].Raw(), recs[1].Raw()}, Position: "p"}
	if err := source.Counted(batchSource{b}, tel).Read(context.Background(), sourcetest.NewRecorder()); err != nil {
		t.Fatal(err)
	}
	got := tel.Snapshot()["batches"]
	if got["batches"] != 1 || got["records"] != 2 || got["bytes"] != uint64(len(b.Records[0])+len(b.Records[1])) {
		t.Errorf("batch counters %v", got)
	}
	var nilTel *telemetry.Sources
	if s := source.Counted(batchSource{b}, nilTel); s.Name() != "batches" {
		t.Error("Counted with nil telemetry must return the source itself")
	}
}

type batchSource struct{ b source.Batch }

func (batchSource) Name() string { return "batches" }
func (s batchSource) Read(ctx context.Context, c source.Consumer) error {
	return c.Batch(ctx, s.b)
}

// TestConsumerEmbeds checks the refusals of the one-kind consumer embeds.
func TestConsumerEmbeds(t *testing.T) {
	ctx := context.Background()
	if err := (source.Inputs{}).Batch(ctx, source.Batch{Scope: "s"}); err == nil {
		t.Error("Inputs took a batch")
	}
	if pos, err := (source.Inputs{}).Resume(ctx, "s"); pos != "" || err != nil {
		t.Errorf("Inputs.Resume = %q, %v", pos, err)
	}
	if err := (source.Batches{}).Input(ctx, source.Input{Ref: "x"}); err == nil {
		t.Error("Batches took an input")
	}
}
