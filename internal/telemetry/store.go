package telemetry

import (
	"math/bits"
	"sync/atomic"
	"time"
)

// Store holds the timeline store counters every backend reports the same
// way, because they are measured outside the backend: how many write
// batches ingest sent and the rows they carried, how long each took, and
// how many entity reads were made and how long they took. Counters only one
// backend has (Postgres transaction retries) live with that backend. Each
// call is a few atomic adds and no I/O; the summary is written once, at
// exit.
//
// All methods accept a nil receiver and then do nothing.
type Store struct {
	Batches   atomic.Uint64 // ReplaceEvents calls
	BatchRows atomic.Uint64 // rows those batches carried

	batchSumUS  atomic.Uint64
	batchLat    [latBuckets]atomic.Uint64
	EntityReads atomic.Uint64 // EntityRows calls
	readSumUS   atomic.Uint64
	readLat     [latBuckets]atomic.Uint64
}

func latBucket(d time.Duration) (uint64, int) {
	us := uint64(0)
	if d > 0 {
		us = uint64(d / time.Microsecond)
	}
	return us, min(bits.Len64(us), latBuckets-1)
}

// Batch counts one ReplaceEvents call of rows rows that took d, commit
// included.
func (s *Store) Batch(rows int, d time.Duration) {
	if s == nil {
		return
	}
	s.Batches.Add(1)
	s.BatchRows.Add(uint64(rows))
	us, b := latBucket(d)
	s.batchSumUS.Add(us)
	s.batchLat[b].Add(1)
}

// EntityRead counts one EntityRows call that took d.
func (s *Store) EntityRead(d time.Duration) {
	if s == nil {
		return
	}
	s.EntityReads.Add(1)
	us, b := latBucket(d)
	s.readSumUS.Add(us)
	s.readLat[b].Add(1)
}

// Snapshot returns the summary's "store" object; nil for a nil receiver.
func (s *Store) Snapshot() map[string]any {
	if s == nil {
		return nil
	}
	hist := func(h *[latBuckets]atomic.Uint64) map[string]uint64 {
		out := map[string]uint64{}
		for i := range h {
			if v := h[i].Load(); v > 0 {
				out[latLabel(i)] = v
			}
		}
		return out
	}
	return map[string]any{
		"batches": s.Batches.Load(), "batch_rows": s.BatchRows.Load(),
		"batch_latency_us_sum": s.batchSumUS.Load(), "batch_latency_us_histogram": hist(&s.batchLat),
		"entity_reads": s.EntityReads.Load(), "entity_read_latency_us_sum": s.readSumUS.Load(),
		"entity_read_latency_us_histogram": hist(&s.readLat),
	}
}

// StoreFields documents the store counters, for docs/telemetry.md.
func StoreFields() [][2]string {
	return [][2]string{
		{"store.batches", "Write batches (ReplaceEvents calls) ingest made; each is one transaction on postgres."},
		{"store.batch_rows", "Rows those batches carried."},
		{"store.batch_latency_us_histogram.<le>", "Batches by time to apply and commit, in the power-of-two microsecond buckets serve uses (lt_1, lt_2, ... ge_67108864)."},
		{"store.batch_latency_us_sum", "Total batch time in microseconds."},
		{"store.entity_reads", "EntityRows calls (one entity's rows)."},
		{"store.entity_read_latency_us_histogram.<le>", "EntityRows calls by latency, power-of-two microsecond buckets."},
		{"store.entity_read_latency_us_sum", "Total EntityRows time in microseconds."},
		{"run.peak_rss_bytes", "Peak resident memory of the process at exit (getrusage), for every backend; 0 where the platform does not report it."},
	}
}
