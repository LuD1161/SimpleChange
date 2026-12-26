package ingest

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/source"
)

// TestConsumerCheckpointsLiveInputsOnly: the consumer reads a Live input
// (stdin) with checkpoints on a context that is not cancelled, so the stop
// channel, not the context, ends it; a file is read whole, with none.
func TestConsumerCheckpointsLiveInputsOnly(t *testing.T) {
	cctx, cancel := context.WithCancel(ctx)
	cancel() // a cancelled context must not end the live read
	saves := 0
	cp := &Checkpoints{Records: 1, Grace: time.Minute, Save: func() error { saves++; return nil }}
	r, m := newRun(t, nil, Options{})
	open := func(s string) func() (io.ReadCloser, error) {
		return func() (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(s)), nil }
	}
	c := r.Consumer(cp)
	if err := c.Input(cctx, source.Input{Ref: "stdin", Live: true, Compression: source.Sniff, Open: open(create + "\n" + policy + "\n")}); err != nil {
		t.Fatal(err)
	}
	if saves != 2 {
		t.Errorf("live input saved %d checkpoints, want one per record (2)", saves)
	}
	if err := c.Input(ctx, source.Input{Ref: "f.jsonl", Open: open(create + "\n")}); err != nil {
		t.Fatal(err)
	}
	if saves != 2 {
		t.Errorf("a file input checkpointed (%d saves)", saves)
	}
	if err := r.Finish(ctx); err != nil {
		t.Fatal(err)
	}
	if rows, _ := m.EntityRows(ctx, "o", "arn:aws:s3:::b"); len(rows) != 2 {
		t.Errorf("rows %d, want 2", len(rows))
	}
	// Ingest takes no record batches, and an input that will not open fails.
	if err := c.Batch(ctx, source.Batch{Scope: "s"}); !errors.Is(err, source.ErrUnsupported) {
		t.Errorf("Batch err = %v", err)
	}
	boom := errors.New("boom")
	err := c.Input(ctx, source.Input{Ref: "x", Open: func() (io.ReadCloser, error) { return nil, boom }})
	if !errors.Is(err, boom) || !strings.HasPrefix(err.Error(), "ingest: ") {
		t.Errorf("open failure = %v", err)
	}
}
