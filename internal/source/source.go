// Package source is the input side of ADR-0006: everything ingest and
// backfill read comes through one Source interface. A source hands its
// consumer either byte inputs (a file, the files of a directory, stdin),
// which the consumer decodes and reads to their end, or batches of raw
// CloudTrail records with the read position reached after each batch
// (LookupEvents pages, a trail's S3 log files), which the consumer persists
// together, so a rerun resumes where the last committed batch left off.
//
// Byte inputs carry no position: a file is read again whole on a rerun and
// the store deduplicates its rows by event id, and stdin is made resumable
// by ingest's checkpoints, which claim coverage for what has been read.
package source

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/gzip"
)

// Source is one place records are read from.
type Source interface {
	// Name is the source's kind, as telemetry reports it: file, dir, stdin,
	// lookup or trail.
	Name() string
	// Read hands every input or batch of the source to c, in the source's
	// order, and returns the first error, from the source or from c.
	Read(ctx context.Context, c Consumer) error
}

// Consumer takes what a source reads. A consumer that only takes one kind
// embeds Inputs or Batches for the other, which refuses it.
type Consumer interface {
	// Input reads one byte input to its end.
	Input(ctx context.Context, in Input) error
	// Resume returns the position scope was read to on earlier runs, as
	// the text the source saved with its last committed batch; "" for
	// none.
	Resume(ctx context.Context, scope string) (string, error)
	// Batch persists one batch's records and its position together.
	Batch(ctx context.Context, b Batch) error
}

// Format is how a byte input's content is laid out.
type Format int

const (
	// JSONL is one JSON value per line.
	JSONL Format = iota
	// Document is one JSON document: a CloudTrail log file's
	// {"Records":[...]}, or an array.
	Document
)

// Compression says how to tell whether a byte input is gzipped.
type Compression int

const (
	// Plain is read as is.
	Plain Compression = iota
	// Gzip is always gunzipped (a file named .gz).
	Gzip
	// Sniff gunzips when the input starts with the gzip magic bytes (a
	// pipe, which has no name to go by).
	Sniff
)

// Input is one byte input.
type Input struct {
	// Ref names the input: in each row's raw_ref and in error messages.
	Ref         string
	Format      Format
	Compression Compression
	// Live marks an input that may never end, such as stdin fed by a
	// tail: a consumer may checkpoint it while it reads.
	Live bool
	// Open opens the input's bytes as stored (compressed when it is).
	Open func() (io.ReadCloser, error)
}

// Decode returns the content of rd, which holds in's bytes as stored,
// gunzipped as in.Compression says, and a function that releases the
// decompressor. A gzip header that will not read is an error.
func (in Input) Decode(rd io.Reader) (io.Reader, func(), error) {
	nop := func() {}
	switch in.Compression {
	case Gzip:
	case Sniff:
		br := bufio.NewReader(rd)
		magic, err := br.Peek(2)
		if err != nil || magic[0] != 0x1f || magic[1] != 0x8b {
			return br, nop, nil
		}
		rd = br
	default:
		return rd, nop, nil
	}
	gz, err := gzip.NewReader(rd)
	if err != nil {
		return nil, nop, err
	}
	return gz, func() { _ = gz.Close() }, nil
}

// Batch is records read together from one stream of a source, and the
// position reached after them.
type Batch struct {
	// Scope is the stream the batch belongs to; its position is saved
	// under it (for AWS, <account>/<region>/<class>).
	Scope string
	// Ref is where the records came from, for each record's raw_ref
	// (s3://bucket/key, lookupevents:<scope>); "" for a batch with no
	// records, which only saves a position.
	Ref string
	// Records are the raw CloudTrail records, each the JSON of one event,
	// in the source's order.
	Records [][]byte
	// Position is the text to save for Scope with the records: opaque to
	// the consumer, read back by the source through Resume.
	Position string
}

// ErrUnsupported is returned by a consumer for the kind of input it does
// not take.
var ErrUnsupported = errors.New("source: this consumer does not take this kind of input")

// Inputs is embedded by a consumer that takes only byte inputs: it refuses
// batches and has no saved positions.
type Inputs struct{}

// Resume reports no saved position.
func (Inputs) Resume(context.Context, string) (string, error) { return "", nil }

// Batch refuses the batch.
func (Inputs) Batch(_ context.Context, b Batch) error {
	return fmt.Errorf("%w: a record batch of %s", ErrUnsupported, b.Scope)
}

// Batches is embedded by a consumer that takes only record batches.
type Batches struct{}

// Input refuses the input.
func (Batches) Input(_ context.Context, in Input) error {
	return fmt.Errorf("%w: byte input %s", ErrUnsupported, in.Ref)
}
