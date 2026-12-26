// Package sourcetest is the conformance suite every source.Source passes
// (ADR-0006): records come out complete and in the source's order, gzipped
// input reads like plain input, a malformed entry is passed over without
// failing the read, an empty input delivers nothing, and a source that saves
// read positions resumes an interrupted read from its last committed batch.
package sourcetest

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/cloudtrail"
	"github.com/LuD1161/SimpleChange/internal/source"
)

// Rec is one synthetic CloudTrail record a fixture stores.
type Rec struct {
	ID   string
	Time time.Time
}

// Raw is the record's JSON.
func (r Rec) Raw() []byte {
	return fmt.Appendf(nil, `{"eventVersion":"1.08","eventID":%q,"eventTime":%q,"eventSource":"s3.amazonaws.com","eventName":"PutObject","readOnly":false,"recipientAccountId":"111111111111"}`,
		r.ID, r.Time.UTC().Format(time.RFC3339))
}

// Recs returns n records one minute apart, newest first, the newest at
// newest.
func Recs(prefix string, n int, newest time.Time) []Rec {
	out := make([]Rec, n)
	for i := range out {
		out[i] = Rec{ID: fmt.Sprintf("%s-%04d", prefix, i), Time: newest.Add(-time.Duration(i) * time.Minute)}
	}
	return out
}

// Options shape one fixture input.
type Options struct {
	// Gzip stores the input gzipped.
	Gzip bool
	// Malformed adds one entry that is not a CloudTrail record, in the
	// middle of the input.
	Malformed bool
}

// Fixture builds one kind of source for the suite.
type Fixture struct {
	// New returns a source that delivers recs (newest first) as the
	// fixture stores them, and the eventIDs in the order the source must
	// deliver them. With no recs the input exists but is empty.
	New func(t *testing.T, recs []Rec, opt Options) (source.Source, []string)
	// Records is how many records the suite stores; large enough for a
	// source that batches to make several batches.
	Records int
	// Gzip says the fixture can store gzipped input (Options.Gzip).
	Gzip bool
	// Positions says the source saves read positions, so an interrupted
	// read resumes.
	Positions bool
	// Overlap is how many records committed before an interruption the
	// resumed read may deliver again: a position at a time boundary or a
	// file key can make the source read its last batch again, and the
	// store deduplicates by event id. More than that means the source
	// started over instead of resuming.
	Overlap int
	// Reread says a finished source read again with its saved positions
	// may deliver records again (a trail rereads its newest files to catch
	// late deliveries); otherwise it must deliver none.
	Reread bool
}

// Recorder is a consumer that decodes byte inputs and keeps batches'
// records and positions in memory. It is safe for concurrent use.
type Recorder struct {
	mu        sync.Mutex
	ids       []string
	malformed int
	positions map[string]string
	units     int
	// FailAt, when positive, makes the FailAt-th input or batch fail with
	// ErrStop before anything of it is kept.
	FailAt int
}

// ErrStop is the error a Recorder's FailAt batch returns.
var ErrStop = errors.New("sourcetest: stopped")

// NewRecorder returns an empty Recorder.
func NewRecorder() *Recorder { return &Recorder{positions: map[string]string{}} }

// IDs returns the eventIDs kept so far, in delivery order, and empties the
// list; positions stay.
func (r *Recorder) IDs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.ids
	r.ids = nil
	return out
}

// Malformed is how many entries were not CloudTrail records.
func (r *Recorder) Malformed() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.malformed
}

// Units is how many inputs and batches were handed over, the failed one
// included.
func (r *Recorder) Units() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.units
}

// fail counts one input or batch and reports whether it is the one to fail.
func (r *Recorder) fail() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.units++
	return r.FailAt > 0 && r.units == r.FailAt
}

func (r *Recorder) Input(_ context.Context, in source.Input) error {
	if r.fail() {
		return ErrStop
	}
	f, err := in.Open()
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	rd, release, err := in.Decode(f)
	if err != nil {
		return err
	}
	defer release()
	fn := func(it cloudtrail.Item) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		if it.Kind == cloudtrail.KindRecord {
			r.ids = append(r.ids, it.Record.EventID)
		} else {
			r.malformed++
		}
		return nil
	}
	if in.Format == source.Document {
		return cloudtrail.ReadDocument(rd, fn)
	}
	return cloudtrail.ReadJSONL(rd, fn)
}

func (r *Recorder) Resume(_ context.Context, scope string) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.positions[scope], nil
}

func (r *Recorder) Batch(_ context.Context, b source.Batch) error {
	if r.fail() {
		return ErrStop
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, raw := range b.Records {
		rec, err := cloudtrail.Parse(raw)
		if err != nil {
			r.malformed++
			continue
		}
		r.ids = append(r.ids, rec.EventID)
	}
	r.positions[b.Scope] = b.Position
	return nil
}

var newest = time.Date(2026, 6, 10, 11, 0, 0, 0, time.UTC)

// Run runs the suite on f.
func Run(t *testing.T, f Fixture) {
	n := f.Records
	if n <= 0 {
		n = 5
	}
	read := func(t *testing.T, s source.Source, r *Recorder) error {
		t.Helper()
		return s.Read(context.Background(), r)
	}
	t.Run("Order", func(t *testing.T) {
		s, want := f.New(t, Recs("ord", n, newest), Options{})
		r := NewRecorder()
		if err := read(t, s, r); err != nil {
			t.Fatal(err)
		}
		if got := r.IDs(); !slices.Equal(got, want) {
			t.Fatalf("delivered %d records %v\nwant %d %v", len(got), got, len(want), want)
		}
		if len(want) != n {
			t.Fatalf("fixture expects %d records, stored %d", len(want), n)
		}
	})
	t.Run("Gzip", func(t *testing.T) {
		if !f.Gzip {
			t.Skip("the source reads no compressed input")
		}
		s, want := f.New(t, Recs("gz", n, newest), Options{Gzip: true})
		r := NewRecorder()
		if err := read(t, s, r); err != nil {
			t.Fatal(err)
		}
		if got := r.IDs(); !slices.Equal(got, want) {
			t.Fatalf("delivered %v\nwant %v", got, want)
		}
	})
	t.Run("Malformed", func(t *testing.T) {
		s, want := f.New(t, Recs("bad", n, newest), Options{Malformed: true})
		r := NewRecorder()
		if err := read(t, s, r); err != nil {
			t.Fatalf("a malformed entry failed the read: %v", err)
		}
		if got := r.IDs(); !slices.Equal(got, want) {
			t.Fatalf("delivered %v\nwant every good record %v", got, want)
		}
	})
	t.Run("Empty", func(t *testing.T) {
		s, want := f.New(t, nil, Options{})
		r := NewRecorder()
		if err := read(t, s, r); err != nil {
			t.Fatal(err)
		}
		if got := r.IDs(); len(got) != 0 || len(want) != 0 {
			t.Fatalf("empty input delivered %v (fixture expects %v)", got, want)
		}
	})
	t.Run("ConsumerError", func(t *testing.T) {
		// The consumer refuses the first input or batch: the read stops
		// with its error and hands over nothing more.
		s, _ := f.New(t, Recs("err", n, newest), Options{})
		r := NewRecorder()
		r.FailAt = 1
		if err := read(t, s, r); !errors.Is(err, ErrStop) {
			t.Fatalf("Read returned %v, want the consumer's %v", err, ErrStop)
		}
		if got := r.Units(); got != 1 {
			t.Errorf("handed over %d inputs or batches, want the 1 that failed", got)
		}
		if got := r.IDs(); len(got) != 0 {
			t.Errorf("records kept after the consumer failed: %v", got)
		}
	})
	t.Run("Cancelled", func(t *testing.T) {
		if !f.Positions {
			t.Skip("a byte input is cancelled by its consumer, which reads it")
		}
		s, _ := f.New(t, Recs("can", n, newest), Options{})
		r := NewRecorder()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := s.Read(ctx, r); !errors.Is(err, context.Canceled) {
			t.Fatalf("Read on a cancelled context returned %v, want %v", err, context.Canceled)
		}
		if got := r.Units(); got != 0 {
			t.Errorf("handed over %d batches on a cancelled context", got)
		}
	})
	t.Run("Resume", func(t *testing.T) {
		if !f.Positions {
			t.Skip("the source saves no read positions: a rerun reads it again whole")
		}
		s, want := f.New(t, Recs("res", n, newest), Options{})
		r := NewRecorder()
		r.FailAt = 2
		if err := read(t, s, r); !errors.Is(err, ErrStop) {
			t.Fatalf("interrupted read returned %v, want %v", err, ErrStop)
		}
		first := r.IDs()
		if len(first) == 0 || len(first) >= len(want) {
			t.Fatalf("the first batch committed %d of %d records; the fixture must make several batches", len(first), len(want))
		}
		r.FailAt = 0
		if err := read(t, s, r); err != nil {
			t.Fatal(err)
		}
		second := r.IDs()
		committed := map[string]bool{}
		for _, id := range first {
			committed[id] = true
		}
		again := 0
		for _, id := range second {
			if committed[id] {
				again++
			}
		}
		if again > f.Overlap {
			t.Errorf("the resumed read delivered %d committed records again (allowed %d): it did not resume from the saved position", again, f.Overlap)
		}
		seen := map[string]bool{}
		for _, id := range slices.Concat(first, second) {
			seen[id] = true
		}
		for _, id := range want {
			if !seen[id] {
				t.Errorf("record %s lost across the interruption", id)
			}
		}
		if len(seen) != len(want) {
			t.Errorf("delivered %d distinct records, want %d", len(seen), len(want))
		}
		// A finished source read again with its positions.
		if err := read(t, s, r); err != nil {
			t.Fatal(err)
		}
		third := r.IDs()
		if !f.Reread && len(third) != 0 {
			t.Errorf("a finished source delivered %d records again: %v", len(third), third)
		}
		for _, id := range third {
			if !slices.Contains(want, id) {
				t.Errorf("rerun delivered unknown record %s", id)
			}
		}
	})
}
