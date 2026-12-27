package ingest

// Damaged-file handling. A damaged input is one the reader cannot get through:
// a file that will not open, will not decode (a truncated gzip, a bad header),
// or whose CloudTrail byte stream ends or corrupts mid-read. It is told apart
// from the two errors that are never the file's fault — a context cancellation
// or interrupt, and a store write that failed — because only the file's own
// damage is safe to skip and carry on from. A malformed *record* is not damage:
// it is already skipped with a warning and the rest of the file is read.
//
// With Options.SkipDamaged the run records each damaged input as skipped and
// continues to the next, instead of stopping the whole run. A skipped file
// still claims no coverage: its span is unknown, so the timeline must not look
// covered there. Without the flag a damaged input stops the run, and its error
// now always names the file.

import (
	"context"
	"errors"
	"fmt"
)

// DamagedInputError is returned for an input that could not be read to its end
// because the file itself is damaged: it would not open, would not decode, or
// its CloudTrail stream was truncated or corrupt. It never wraps a context
// cancellation, an interrupt (ErrInterrupted), or a store error. Under
// Options.SkipDamaged the run records the input as skipped and carries on
// instead of returning it; otherwise it stops the run, naming the file.
type DamagedInputError struct {
	Ref string // the input's raw_ref (its file name)
	Err error  // the underlying open, decode or read error
}

func (e *DamagedInputError) Error() string { return fmt.Sprintf("ingest: %s: %v", e.Ref, e.Err) }
func (e *DamagedInputError) Unwrap() error { return e.Err }

// stepFault tags an error that the per-record step callback raised — a context
// cancellation or a store write — as it travels back out through the CloudTrail
// reader's single error return. It lets readFault tell such an error apart from
// the reader's own failure on a damaged file, which is the only kind that may
// be skipped. It is never returned to a caller: readFault unwraps it.
type stepFault struct{ err error }

func (e stepFault) Error() string { return e.err.Error() }
func (e stepFault) Unwrap() error { return e.err }

// step wraps a per-record callback so any error it returns is tagged as a
// stepFault. The CloudTrail readers return a callback's error verbatim and
// their own read error wrapped under "cloudtrail:", so the tag is what readFault
// keys on to separate the two.
func step(fn func() error) error {
	if err := fn(); err != nil {
		return stepFault{err}
	}
	return nil
}

// readFault classifies the error a CloudTrail reader returned for input ref.
// A nil error stays nil. A stepFault is unwrapped to the callback's own error
// (a context or store error): always fatal, never damage. An interrupt or a
// context cancellation that surfaced as the reader's error is returned as-is: a
// deliberate stop is not damage. Anything else is the reader's own failure on
// the bytes — a truncated or corrupt file — and becomes a DamagedInputError.
func readFault(ref string, err error) error {
	if err == nil {
		return nil
	}
	var sf stepFault
	if errors.As(err, &sf) {
		return sf.err
	}
	if errors.Is(err, ErrInterrupted) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return &DamagedInputError{Ref: ref, Err: err}
}

// SkippedInput records one damaged input skipped under Options.SkipDamaged: its
// raw_ref (file name) and the error that damaged it.
type SkippedInput struct {
	Ref string
	Err error
}

// Skipped returns the damaged inputs skipped under Options.SkipDamaged, in the
// order the run reached them. It is empty without the flag, and safe to read
// after the run's reads have finished (Finish, or the error return of the last
// read): the writer is the only goroutine that appends to it.
func (r *Run) Skipped() []SkippedInput { return r.skipped }

// skip records a damaged input as skipped and counts it. The writer goroutine
// is the only caller, so no lock is needed.
func (r *Run) skip(ref string, err error) {
	r.skipped = append(r.skipped, SkippedInput{Ref: ref, Err: err})
	if r.tel != nil {
		r.tel.FilesSkipped.Add(1)
	}
}

// damaged decides what to do with a damaged input whose unread remainder, if
// any, the caller has already dropped. Under SkipDamaged it records the input
// skipped, counts it toward files-done so progress still completes, and returns
// nil so the run goes on to the next input. Otherwise it returns err unchanged,
// stopping the run with the file named. The writer goroutine is the only caller.
func (r *Run) damaged(err *DamagedInputError) error {
	if !r.opt.SkipDamaged {
		return err
	}
	r.skip(err.Ref, err.Err)
	r.filesDone.Add(1)
	return nil
}
