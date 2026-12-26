package telemetry

import "sync/atomic"

// rawOutcomes are how reading a full record back can end
// (rawsource.Outcome), in the order of RawReads' counters.
var rawOutcomes = [...]string{"ok", "no_pointer", "gone", "denied", "not_in_file", "unavailable"}

// RawReads counts full records read back from their log files, by outcome.
// Its methods accept a nil receiver and then do nothing.
type RawReads struct {
	n [len(rawOutcomes)]atomic.Uint64
}

// Count adds one read that ended with outcome.
func (r *RawReads) Count(outcome string) {
	if r == nil {
		return
	}
	for i, o := range rawOutcomes {
		if o == outcome {
			r.n[i].Add(1)
		}
	}
}

// Snapshot is the counters by outcome, or nil when nothing was read.
func (r *RawReads) Snapshot() map[string]uint64 {
	if r == nil {
		return nil
	}
	var out map[string]uint64
	for i, o := range rawOutcomes {
		if v := r.n[i].Load(); v > 0 {
			if out == nil {
				out = map[string]uint64{}
			}
			out[o] = v
		}
	}
	return out
}

// RawReadFields documents RawReads, for docs/telemetry.md.
func RawReadFields() [][2]string {
	return [][2]string{
		{"raw_reads.ok", "Full CloudTrail records read back from their log file for the raw view."},
		{"raw_reads.no_pointer", "Raw views of a record that did not come from a file (piped input, LookupEvents)."},
		{"raw_reads.gone", "Raw views whose log file no longer exists."},
		{"raw_reads.denied", "Raw views whose log file could not be opened for lack of permission."},
		{"raw_reads.not_in_file", "Raw views whose log file no longer holds the event."},
		{"raw_reads.unavailable", "Raw views whose log file could not be read for another reason."},
	}
}
