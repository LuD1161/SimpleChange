package ingest

import (
	"bytes"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSampler returns fixed counts, standing in for Run.Stats.
type fakeSampler struct {
	files   int64
	records uint64
}

func (f fakeSampler) Stats() (int64, uint64) { return f.files, f.records }

// syncBuf is a mutex-guarded buffer: the progress goroutine writes to it while
// the test reads, so -race stays quiet.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestProgressPrintLines(t *testing.T) {
	t0 := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name  string
		total int
		now   time.Time
		files int64
		recs  uint64
		rate  float64
		final bool
		want  string
	}{
		{
			name: "progress with eta", total: 10, now: t0.Add(2 * time.Second),
			files: 4, recs: 100, rate: 50, final: false,
			// elapsed 2s over 4 files -> 500ms/file, 6 left -> ETA 3s.
			want: "simple-change: progress: 4/10 files, 100 records, 50 rec/s, ETA 3s\n",
		},
		{
			name: "progress without total has no eta", total: 0, now: t0.Add(1 * time.Second),
			files: 3, recs: 60, rate: 60, final: false,
			want: "simple-change: progress: 3 files, 60 records, 60 rec/s\n",
		},
		{
			name: "final summary", total: 10, now: t0.Add(4 * time.Second),
			files: 10, recs: 200, rate: 0, final: true,
			// avg 200 records / 4s = 50 rec/s.
			want: "simple-change: done: 10/10 files, 200 records, 50 rec/s avg, 4s elapsed\n",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var buf bytes.Buffer
			p := &Progress{w: &buf, total: c.total, start: t0, now: func() time.Time { return t0 }}
			p.print(c.now, c.files, c.recs, c.rate, c.final)
			if got := buf.String(); got != c.want {
				t.Fatalf("print:\n got %q\nwant %q", got, c.want)
			}
		})
	}
}

func TestProgressETA(t *testing.T) {
	p := &Progress{total: 8}
	cases := []struct {
		name    string
		total   int
		files   int64
		elapsed time.Duration
		want    time.Duration
		ok      bool
	}{
		{"half done", 8, 4, 2 * time.Second, 2 * time.Second, true},
		{"unknown total", 0, 4, time.Second, 0, false},
		{"no files yet", 8, 0, time.Second, 0, false},
		{"all done", 8, 8, time.Second, 0, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p.total = c.total
			got, ok := p.eta(c.files, c.elapsed)
			if ok != c.ok || (ok && got != c.want) {
				t.Fatalf("eta(%d,%s) = %s,%v; want %s,%v", c.files, c.elapsed, got, ok, c.want, c.ok)
			}
		})
	}
}

func TestProgressLifecycle(t *testing.T) {
	sb := &syncBuf{}
	// A short interval so the loop ticks and prints at least one live line
	// before Stop; the real clock is fine because we assert content, not timing.
	p := NewProgress(sb, fakeSampler{files: 2, records: 50}, 2, time.Millisecond, nil)
	// Wait until at least one live "progress:" line has been printed.
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(sb.String(), "simple-change: progress:") {
		if time.Now().After(deadline) {
			t.Fatal("no live progress line was printed")
		}
		time.Sleep(time.Millisecond)
	}
	p.Stop()
	p.Stop() // idempotent: must not panic or print a second summary.

	out := sb.String()
	if !strings.Contains(out, "simple-change: done: 2/2 files, 50 records") {
		t.Fatalf("missing final summary line:\n%s", out)
	}
	if n := strings.Count(out, "done:"); n != 1 {
		t.Fatalf("want exactly one final summary, got %d:\n%s", n, out)
	}
}

func TestProgressDefaultInterval(t *testing.T) {
	// interval <= 0 falls back to DefaultProgressInterval; a nil clock to
	// time.Now. Stop at once so the one-second ticker never fires.
	sb := &syncBuf{}
	p := NewProgress(sb, fakeSampler{files: 1, records: 10}, 0, 0, nil)
	if p.every != DefaultProgressInterval {
		t.Fatalf("every = %s, want default %s", p.every, DefaultProgressInterval)
	}
	p.Stop()
	if !strings.Contains(sb.String(), "simple-change: done: 1 files, 10 records") {
		t.Fatalf("missing summary with unknown total:\n%s", sb.String())
	}
}

func TestIsTerminal(t *testing.T) {
	if IsTerminal(&bytes.Buffer{}) {
		t.Error("a bytes.Buffer is not a terminal")
	}
	f, err := os.CreateTemp(t.TempDir(), "prog")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if IsTerminal(f) {
		t.Error("a regular file is not a terminal")
	}
}

// While a phase runs (the session cleanup after the last record), the live
// line names it and its elapsed time instead of a 0 rec/s rate, and its end
// prints the outcome and how long it took. A nil Progress ignores phases.
func TestProgressPhase(t *testing.T) {
	sb := &syncBuf{}
	p := NewProgress(sb, fakeSampler{files: 1, records: 10}, 1, time.Millisecond, nil)
	end := p.Phase("cleaning up sessions")
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(sb.String(), "simple-change: cleaning up sessions… ") {
		if time.Now().After(deadline) {
			t.Fatal("no phase line was printed")
		}
		time.Sleep(time.Millisecond)
	}
	end("removed 3")
	at := len(sb.String())
	time.Sleep(20 * time.Millisecond)
	p.Stop()
	out := sb.String()
	if !strings.Contains(out, "simple-change: cleaning up sessions: removed 3, took ") {
		t.Fatalf("missing phase end line:\n%s", out)
	}
	if strings.Contains(out[at:], "cleaning up sessions…") {
		t.Fatalf("phase printed after it ended:\n%s", out)
	}
	if !strings.Contains(out[at:], "rec/s") {
		t.Fatalf("rate not back after the phase:\n%s", out)
	}
	// Between the phase start and its end no rate line is printed.
	phase := out[strings.Index(out, "cleaning up sessions…"):strings.Index(out, "cleaning up sessions: removed")]
	if strings.Contains(phase, "rec/s") {
		t.Fatalf("rate printed during the phase:\n%s", phase)
	}

	var none *Progress
	none.Phase("x")("y")

	for _, c := range []struct {
		d    time.Duration
		want string
	}{{1234567 * time.Microsecond, "1.2s"}, {4321 * time.Microsecond, "4ms"}, {83 * time.Second, "1m23s"}} {
		if got := roundDuration(c.d).String(); got != c.want {
			t.Errorf("roundDuration(%v) = %s, want %s", c.d, got, c.want)
		}
	}
}
