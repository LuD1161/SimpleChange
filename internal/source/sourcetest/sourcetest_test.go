package sourcetest

import (
	"bytes"
	"context"
	"io"
	"strconv"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/source"
)

// memSource is a record source over memory: batches of two records, one
// stream, its position the index of the next record. It runs the suite's
// position cases on the suite itself.
type memSource struct{ recs [][]byte }

func (memSource) Name() string { return "mem" }

func (s memSource) Read(ctx context.Context, c source.Consumer) error {
	pos, err := c.Resume(ctx, "mem")
	if err != nil {
		return err
	}
	i, _ := strconv.Atoi(pos)
	for i < len(s.recs) || (i == 0 && len(s.recs) == 0) {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := min(i+2, len(s.recs))
		if err := c.Batch(ctx, source.Batch{Scope: "mem", Ref: "mem", Records: s.recs[i:end], Position: strconv.Itoa(end)}); err != nil {
			return err
		}
		if end == len(s.recs) {
			break
		}
		i = end
	}
	return nil
}

func TestSuiteOnMemory(t *testing.T) {
	Run(t, Fixture{Records: 7, Positions: true,
		New: func(t *testing.T, recs []Rec, opt Options) (source.Source, []string) {
			s := memSource{}
			var want []string
			for i, r := range recs {
				if opt.Malformed && i == len(recs)/2 {
					s.recs = append(s.recs, []byte(`{"not":"a record"}`))
				}
				s.recs = append(s.recs, r.Raw())
				want = append(want, r.ID)
			}
			return s, want
		}})
}

// TestSuiteOnBytes runs the byte-input cases on a JSON-lines reader.
func TestSuiteOnBytes(t *testing.T) {
	Run(t, Fixture{Records: 4,
		New: func(t *testing.T, recs []Rec, opt Options) (source.Source, []string) {
			var b bytes.Buffer
			var want []string
			for i, r := range recs {
				if opt.Malformed && i == len(recs)/2 {
					b.WriteString("{broken\n")
				}
				b.Write(r.Raw())
				b.WriteByte('\n')
				want = append(want, r.ID)
			}
			return byteSource{b.Bytes()}, want
		}})
}

type byteSource struct{ b []byte }

func (byteSource) Name() string { return "bytes" }

func (s byteSource) Read(ctx context.Context, c source.Consumer) error {
	return c.Input(ctx, source.Input{Ref: "bytes", Open: func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(s.b)), nil
	}})
}

func TestRecorderCountsMalformed(t *testing.T) {
	r := NewRecorder()
	if err := (byteSource{[]byte("{broken\n")}).Read(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if err := r.Batch(context.Background(), source.Batch{Scope: "s", Records: [][]byte{[]byte("nope")}}); err != nil {
		t.Fatal(err)
	}
	if r.Malformed() != 2 {
		t.Errorf("malformed = %d, want 2", r.Malformed())
	}
}
