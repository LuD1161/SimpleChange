package ingest

import (
	"maps"
	"math/bits"
	"slices"
	"sort"
	"time"
)

// seconds is a set of Unix seconds (eventTimes). Coverage and trail-stop
// evidence only ask which seconds an account has events in: the earliest,
// the latest, the widest gap between two consecutive ones, and the nearest
// one on either side of a time. Repeats of a second answer none of these
// differently, so the set keeps each second once.
//
// It is a sparse bitmap of 2^16-second (about 18-hour) chunks. A chunk
// holds its seconds as a sorted list while it has few, and as a fixed
// 8 KiB bitmap once it has more, so memory follows the time span the
// events cover (at most span/8 bytes), not their number: ten million events
// over three years cost about as much as one million over the same years.
type seconds struct {
	chunks map[int64]*chunk
}

const (
	chunkShift = 16
	chunkSpan  = 1 << chunkShift
	chunkMask  = chunkSpan - 1
	// chunkListMax is where a chunk switches from a list (2 bytes a second)
	// to a bitmap (8 KiB): the bitmap is smaller beyond it.
	chunkListMax = chunkSpan / 16
)

type chunk struct {
	list []uint16 // sorted, no repeats; nil once bits is set
	bits *[chunkSpan / 64]uint64
}

func newSeconds() *seconds { return &seconds{chunks: map[int64]*chunk{}} }

func (s *seconds) empty() bool { return s == nil || len(s.chunks) == 0 }

// add puts t in the set.
func (s *seconds) add(t int64) {
	k, off := t>>chunkShift, uint16(t&chunkMask)
	c := s.chunks[k]
	if c == nil {
		c = &chunk{}
		s.chunks[k] = c
	}
	c.add(off)
}

func (c *chunk) add(off uint16) {
	if c.bits != nil {
		c.bits[off/64] |= 1 << (off % 64)
		return
	}
	// eventTimes mostly arrive in order: appending is the common case.
	if n := len(c.list); n == 0 || c.list[n-1] < off {
		c.list = append(c.list, off)
	} else {
		i, found := slices.BinarySearch(c.list, off)
		if found {
			return
		}
		c.list = slices.Insert(c.list, i, off)
	}
	if len(c.list) > chunkListMax {
		c.bits = new([chunkSpan / 64]uint64)
		for _, o := range c.list {
			c.bits[o/64] |= 1 << (o % 64)
		}
		c.list = nil
	}
}

// each calls fn for every offset of the chunk in ascending order until fn
// returns false; it reports whether it went through all of them.
func (c *chunk) each(fn func(off uint16) bool) bool {
	if c.bits == nil {
		for _, o := range c.list {
			if !fn(o) {
				return false
			}
		}
		return true
	}
	for w, word := range c.bits {
		for word != 0 {
			b := bits.TrailingZeros64(word)
			word &= word - 1
			if !fn(uint16(w*64 + b)) {
				return false
			}
		}
	}
	return true
}

// keys returns the chunk keys in ascending order.
func (s *seconds) keys() []int64 { return slices.Sorted(maps.Keys(s.chunks)) }

// each calls fn for every second of the set in ascending order until fn
// returns false.
func (s *seconds) each(fn func(t int64) bool) {
	if s == nil {
		return
	}
	for _, k := range s.keys() {
		base := k << chunkShift
		if !s.chunks[k].each(func(off uint16) bool { return fn(base + int64(off)) }) {
			return
		}
	}
}

// merge adds every second of o to s.
func (s *seconds) merge(o *seconds) {
	o.each(func(t int64) bool { s.add(t); return true })
}

// span gives the earliest and latest second at or before cut, and the
// widest gap between two consecutive ones; ok is false when there is none.
func (s *seconds) span(cut int64) (sp tenantSpan, ok bool) {
	var first, prev, widest int64
	s.each(func(t int64) bool {
		if t > cut {
			return false
		}
		if !ok {
			first, ok = t, true
		} else {
			widest = max(widest, t-prev)
		}
		prev = t
		return true
	})
	if !ok {
		return tenantSpan{}, false
	}
	return tenantSpan{from: time.Unix(first, 0).UTC(), to: time.Unix(prev, 0).UTC(), widest: time.Duration(widest) * time.Second}, true
}

// sortedSeconds is a read-only view of a set for nearest-second queries.
type sortedSeconds struct {
	s    *seconds
	keys []int64
}

func (s *seconds) sorted() sortedSeconds { return sortedSeconds{s: s, keys: s.keys()} }

// firstAfter returns the smallest second greater than x.
func (v sortedSeconds) firstAfter(x int64) (int64, bool) {
	kx := x >> chunkShift
	for i := sort.Search(len(v.keys), func(i int) bool { return v.keys[i] >= kx }); i < len(v.keys); i++ {
		base := v.keys[i] << chunkShift
		var got int64
		found := false
		v.s.chunks[v.keys[i]].each(func(off uint16) bool {
			if t := base + int64(off); t > x {
				got, found = t, true
				return false
			}
			return true
		})
		if found {
			return got, true
		}
	}
	return 0, false
}

// lastBefore returns the largest second less than x.
func (v sortedSeconds) lastBefore(x int64) (int64, bool) {
	kx := x >> chunkShift
	for i := sort.Search(len(v.keys), func(i int) bool { return v.keys[i] > kx }) - 1; i >= 0; i-- {
		base := v.keys[i] << chunkShift
		var got int64
		found := false
		v.s.chunks[v.keys[i]].each(func(off uint16) bool {
			t := base + int64(off)
			if t >= x {
				return false
			}
			got, found = t, true
			return true
		})
		if found {
			return got, true
		}
	}
	return 0, false
}
