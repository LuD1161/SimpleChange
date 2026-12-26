package telemetry

import (
	"sort"
	"sync"
	"sync/atomic"
)

// Sources counts what each input source of a run delivered (ADR-0006): the
// byte inputs it opened (files, stdin) and their bytes as read, compressed
// ones included, and the record batches it handed over (LookupEvents pages,
// trail log files) with their records and bytes. A source looks up its
// counters once per input or batch, never per event, and a byte input adds
// its total once, when it is closed; the summary is written once, at exit.
//
// All methods accept a nil receiver and then do nothing.
type Sources struct {
	mu sync.Mutex
	m  map[string]*SourceCounts
}

// SourceCounts are one source's counters.
type SourceCounts struct {
	Inputs  atomic.Uint64 // byte inputs opened
	Batches atomic.Uint64 // record batches handed over
	Records atomic.Uint64 // records in those batches
	Bytes   atomic.Uint64 // bytes read from inputs, plus the bytes of batch records
}

// For returns the counters of the source named name, creating them on first
// use; nil for a nil receiver.
func (s *Sources) For(name string) *SourceCounts {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]*SourceCounts{}
	}
	c := s.m[name]
	if c == nil {
		c = &SourceCounts{}
		s.m[name] = c
	}
	return c
}

// Snapshot returns the summary's "sources" object: each source that was
// read, by name, with its non-zero counters; nil when none was.
func (s *Sources) Snapshot() map[string]map[string]uint64 {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.m) == 0 {
		return nil
	}
	names := make([]string, 0, len(s.m))
	for n := range s.m {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make(map[string]map[string]uint64, len(names))
	for _, n := range names {
		c := s.m[n]
		v := map[string]uint64{}
		for k, x := range map[string]uint64{
			"inputs": c.Inputs.Load(), "batches": c.Batches.Load(),
			"records": c.Records.Load(), "bytes": c.Bytes.Load(),
		} {
			if x > 0 {
				v[k] = x
			}
		}
		out[n] = v
	}
	return out
}

// SourceFields documents the source counters, for docs/telemetry.md.
func SourceFields() [][2]string {
	return [][2]string{
		{"sources.<name>", "One object per input source the command read: `file` (a path given to `--in`), `dir` (the files of a directory given to `--in`), `stdin` (`--in -`), `lookup` (backfill through CloudTrail LookupEvents) and `trail` (backfill from a trail's S3 log files). A counter that stayed 0 is left out."},
		{"sources.<name>.inputs", "Byte inputs the source opened: files, or stdin."},
		{"sources.<name>.batches", "Record batches the source handed over: LookupEvents pages, or trail log files, including the empty batches that only save a read position."},
		{"sources.<name>.records", "Records in those batches."},
		{"sources.<name>.bytes", "Bytes read from the source's inputs as stored (a gzipped file counts its compressed size), plus the bytes of its batches' records."},
	}
}
