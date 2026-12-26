package source

import (
	"context"
	"io"

	"github.com/LuD1161/SimpleChange/internal/telemetry"
)

// Counted wraps s so that what it delivers is counted in t, under the name
// of each part of a Multi or under s's own name. A nil t returns s.
func Counted(s Source, t *telemetry.Sources) Source {
	if t == nil {
		return s
	}
	if m, ok := s.(Multi); ok {
		out := make(Multi, len(m))
		for i, p := range m {
			out[i] = Counted(p, t)
		}
		return out
	}
	return counted{Source: s, t: t}
}

type counted struct {
	Source
	t *telemetry.Sources
}

func (s counted) Read(ctx context.Context, c Consumer) error {
	return s.Source.Read(ctx, countingConsumer{Consumer: c, n: s.t.For(s.Name())})
}

type countingConsumer struct {
	Consumer
	n *telemetry.SourceCounts
}

func (c countingConsumer) Input(ctx context.Context, in Input) error {
	c.n.Inputs.Add(1)
	open := in.Open
	in.Open = func() (io.ReadCloser, error) {
		rc, err := open()
		if err != nil {
			return nil, err
		}
		return &countingReader{rc: rc, n: c.n}, nil
	}
	return c.Consumer.Input(ctx, in)
}

func (c countingConsumer) Batch(ctx context.Context, b Batch) error {
	c.n.Batches.Add(1)
	c.n.Records.Add(uint64(len(b.Records)))
	var bytes int
	for _, r := range b.Records {
		bytes += len(r)
	}
	c.n.Bytes.Add(uint64(bytes))
	return c.Consumer.Batch(ctx, b)
}

// countingReader counts the bytes read through it locally and adds the
// total to the shared counter once, on Close, so reading costs no atomic
// operation.
type countingReader struct {
	rc io.ReadCloser
	n  *telemetry.SourceCounts
	k  uint64
}

func (r *countingReader) Read(p []byte) (int, error) {
	n, err := r.rc.Read(p)
	r.k += uint64(n)
	return n, err
}

func (r *countingReader) Close() error {
	r.n.Bytes.Add(r.k)
	r.k = 0
	return r.rc.Close()
}
