package attrib

import (
	"encoding/binary"
	"hash/maphash"
	"math"
	"time"
)

// linkHash is a 128-bit fingerprint used for the bounded-memory sets of a
// large stored-answer run: a link query may touch millions of sessions or
// answers, and keeping their full strings would cost gigabytes. It is the
// keyed maphash of the run: the two 64-bit lanes come from two random
// per-run seeds, so collisions and low-bit clustering cannot be crafted
// offline, and the probability of a random collision is negligible
// (2^-128). A match in a set of fingerprints is a real duplicate for
// practical purposes.
type linkHash struct{ a, b uint64 }

// hashKey is the per-run key for all fingerprints of one Update call.
type hashKey struct {
	seed1, seed2 maphash.Seed
}

func newHashKey() hashKey {
	return hashKey{seed1: maphash.MakeSeed(), seed2: maphash.MakeSeed()}
}

// hashParts returns the keyed fingerprint of an ordered list of strings.
// Part boundaries and lengths are part of the hashed input.
func (k hashKey) hashParts(parts ...string) linkHash {
	var h maphash.Hash
	var lenBuf [binary.MaxVarintLen64]byte
	writeParts := func() uint64 {
		for _, s := range parts {
			n := binary.PutUvarint(lenBuf[:], uint64(len(s)))
			_, _ = h.Write(lenBuf[:n])
			_, _ = h.WriteString(s)
		}
		return h.Sum64()
	}
	h.SetSeed(k.seed1)
	a := writeParts()
	h.SetSeed(k.seed2)
	b := writeParts()
	if a == 0 && b == 0 {
		b = 1
	}
	return linkHash{a: a, b: b}
}

func (k hashKey) linkedHash(kind, value string) linkHash {
	return k.hashParts(kind, value)
}

// linkSet is an open-addressing set of 128-bit fingerprints. Its slots are
// 16 bytes each, so millions of entries fit in tens of megabytes instead
// of the hundreds a map of the full strings takes.
type linkSet struct {
	slots []linkHash
	n     int
}

func (s *linkSet) add(h linkHash) bool {
	if len(s.slots) == 0 {
		s.slots = make([]linkHash, 1024)
	}
	if (s.n+1)*10 >= len(s.slots)*7 {
		s.grow()
	}
	mask := uint64(len(s.slots) - 1)
	i := h.a & mask
	for {
		cur := s.slots[i]
		if cur.a == 0 && cur.b == 0 {
			s.slots[i] = h
			s.n++
			return true
		}
		if cur == h {
			return false
		}
		i = (i + 1) & mask
	}
}

func (s *linkSet) contains(h linkHash) bool {
	if len(s.slots) == 0 {
		return false
	}
	mask := uint64(len(s.slots) - 1)
	i := h.a & mask
	for {
		cur := s.slots[i]
		if cur.a == 0 && cur.b == 0 {
			return false
		}
		if cur == h {
			return true
		}
		i = (i + 1) & mask
	}
}

func (s *linkSet) grow() {
	old := s.slots
	s.slots = make([]linkHash, len(old)*2)
	mask := uint64(len(s.slots) - 1)
	for _, h := range old {
		if h.a == 0 && h.b == 0 {
			continue
		}
		i := h.a & mask
		for s.slots[i] != (linkHash{}) {
			i = (i + 1) & mask
		}
		s.slots[i] = h
	}
}

// timeKey turns a link's "from" time into an ordered int64: the zero time
// keeps its meaning of the smallest bound (every answer).
func timeKey(t time.Time) int64 {
	if t.IsZero() {
		return math.MinInt64
	}
	return t.UnixNano()
}

func timeFromKey(n int64) time.Time {
	if n == math.MinInt64 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// sessionLinkSet remembers session-derived links already queried, with the
// earliest bound used. If a duplicate link arrives with an earlier bound
// (an older session with the same ARN after a newer one in ingest order),
// the caller queries only the newly covered time range. The parallel
// slices are 16 + 8 bytes per slot.
type sessionLinkSet struct {
	slots []linkHash
	from  []int64
	n     int
}

func (s *sessionLinkSet) grow() {
	oldH, oldF := s.slots, s.from
	s.slots = make([]linkHash, len(oldH)*2)
	s.from = make([]int64, len(s.slots))
	mask := uint64(len(s.slots) - 1)
	for i, h := range oldH {
		if h.a == 0 && h.b == 0 {
			continue
		}
		j := h.a & mask
		for s.slots[j] != (linkHash{}) {
			j = (j + 1) & mask
		}
		s.slots[j] = h
		s.from[j] = oldF[i]
	}
}

// begin records a link query starting at from. It reports whether the link
// was already in the set, whether a query must run (new, or an earlier
// bound), and the previous (later) bound when it was seen before.
func (s *sessionLinkSet) begin(h linkHash, from int64) (existed, update bool, prevFrom int64) {
	if len(s.slots) == 0 {
		s.slots = make([]linkHash, 1024)
		s.from = make([]int64, 1024)
	}
	if (s.n+1)*10 >= len(s.slots)*7 {
		s.grow()
	}
	mask := uint64(len(s.slots) - 1)
	i := h.a & mask
	for {
		cur := s.slots[i]
		if cur.a == 0 && cur.b == 0 {
			s.slots[i] = h
			s.from[i] = from
			s.n++
			return false, true, 0
		}
		if cur == h {
			if from < s.from[i] {
				old := s.from[i]
				s.from[i] = from
				return true, true, old
			}
			return true, false, s.from[i]
		}
		i = (i + 1) & mask
	}
}
