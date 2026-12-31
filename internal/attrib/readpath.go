package attrib

import (
	"context"
	"fmt"
	"io"
	"sync/atomic"
)

// Read path (ADR-0022 section 5): show, export and the web read a change's
// answer from the store when the stored answers can be trusted for this
// run, else they run the full engine and say why. Either way flags
// (path, ClickOps, managed and planned in code, which read the Terraform
// state) and manual rows are worked out at read, so a new Terraform state
// or a manual row changes the output without reopening a stored answer.

// ReadySource says whether the stored answers of org can be read as they
// are for a run under the given configuration hash: written by this engine
// version under that configuration, and current. why is the stated reason
// when they cannot. The core's Ready implements it (HOOKS.md).
type ReadySource interface {
	Ready(ctx context.Context, org, configHash string) (ok bool, why string, err error)
}

// ReadTelemetry counts which way reads went.
type ReadTelemetry struct {
	Stored   atomic.Uint64 // reads served from stored answers
	Fallback atomic.Uint64 // reads that ran the full engine
}

// Snapshot is the counters; nil for a nil receiver.
func (t *ReadTelemetry) Snapshot() map[string]uint64 {
	if t == nil {
		return nil
	}
	return map[string]uint64{"attr_read_stored": t.Stored.Load(), "attr_read_full_engine": t.Fallback.Load()}
}

// ReadMode is how one command reads attribution.
type ReadMode struct {
	Stored bool   // serve stored answers
	Reason string // why not, when Stored is false
}

// ChooseRead decides how a reading command attributes: stored answers when
// src (nil: a store that keeps none, such as the JSONL snapshot) says they
// are ready under configHash, else the full engine. A fallback prints its
// reason once to stderr (nil: no line) and is counted; an error from the
// store is returned, never hidden behind a fallback.
func ChooseRead(ctx context.Context, src ReadySource, org, configHash string, stderr io.Writer, tel *ReadTelemetry) (ReadMode, error) {
	m := ReadMode{Reason: "this store keeps no attribution answers"}
	if src != nil {
		ok, why, err := src.Ready(ctx, org, configHash)
		if err != nil {
			return ReadMode{}, err
		}
		m = ReadMode{Stored: ok, Reason: why}
	}
	if tel != nil {
		if m.Stored {
			tel.Stored.Add(1)
		} else {
			tel.Fallback.Add(1)
		}
	}
	if !m.Stored && stderr != nil {
		_, _ = fmt.Fprintf(stderr, "simple-change: attribution from the full engine, not stored answers: %s\n", m.Reason)
	}
	return m, nil
}

// FinishStored turns a decoded stored actor part into the answer a read
// shows: manual rows first, then the flags under this run's Terraform
// state. It is exactly what Attribute does after actorPart, so a stored
// read and a full-engine read of the same change print the same answer.
func (e *Engine) FinishStored(r Result, si signIn, in Input, m *ManualRows, originUsers []string) Result {
	return e.finishManual(r, &in, si, m, originUsers)
}
