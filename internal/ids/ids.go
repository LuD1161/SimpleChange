// Package ids generates the identifiers the envelope needs.
//
// Go's standard library has no UUID generator (as of Go 1.26), and the
// envelope needs UUIDv7 specifically: its leading 48 bits are a millisecond
// timestamp, so ids sort by creation time, which keeps database indexes
// append-mostly. This is a small implementation of RFC 9562 section 5.7,
// so the module does not take a dependency for roughly forty lines.
//
// The package is separate from envelope because ids are also needed for
// things that are not envelopes (correlation ids, case ids) and because it
// has no dependency on the schema machinery.
package ids

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// generator hands out UUIDv7 values that are strictly increasing within one
// process. It follows RFC 9562 section 6.2, method 1: the 12 bits after the
// version nibble (rand_a) hold a counter that is seeded randomly when the
// millisecond changes and incremented for each further id in that
// millisecond. If the counter would overflow, the timestamp is advanced by
// one millisecond instead (the RFC allows this), so ordering is never lost.
// A clock that steps backwards is ignored: the last timestamp is kept.
type generator struct {
	mu     sync.Mutex
	now    func() time.Time
	lastMs int64
	seq    uint16
}

var std = &generator{now: time.Now}

// New returns a fresh UUIDv7 in its canonical lowercase text form.
func New() string { return std.next() }

func (g *generator) next() string {
	var rnd [10]byte
	// Since Go 1.24 crypto/rand.Read does not return an error: it crashes the
	// program if the OS cannot supply randomness.
	_, _ = rand.Read(rnd[:])

	g.mu.Lock()
	ms := g.now().UnixMilli()
	switch {
	case ms > g.lastMs:
		g.lastMs = ms
		// Seed below 0x800 so there are 2048 increments of headroom
		// before the counter overflows within one millisecond.
		g.seq = (uint16(rnd[8])<<8 | uint16(rnd[9])) & 0x7ff
	case g.seq < 0xfff:
		g.seq++
	default:
		g.lastMs++
		g.seq = 0
	}
	ts, seq := g.lastMs, g.seq
	g.mu.Unlock()

	var u [16]byte
	u[0], u[1], u[2] = byte(ts>>40), byte(ts>>32), byte(ts>>24)
	u[3], u[4], u[5] = byte(ts>>16), byte(ts>>8), byte(ts)
	u[6] = 0x70 | byte(seq>>8) // version 7
	u[7] = byte(seq)
	copy(u[8:], rnd[:8])
	u[8] = 0x80 | u[8]&0x3f // variant 10

	var out [36]byte
	hex.Encode(out[0:8], u[0:4])
	out[8] = '-'
	hex.Encode(out[9:13], u[4:6])
	out[13] = '-'
	hex.Encode(out[14:18], u[6:8])
	out[18] = '-'
	hex.Encode(out[19:23], u[8:10])
	out[23] = '-'
	hex.Encode(out[24:36], u[10:16])
	return string(out[:])
}

// IsV7 reports whether s is a canonical (lowercase, hyphenated) UUIDv7 with
// the RFC 9562 variant bits. It matches the envelope schema's id pattern.
func IsV7(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		case 14:
			if c != '7' {
				return false
			}
		case 19:
			if c != '8' && c != '9' && c != 'a' && c != 'b' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// Time returns the creation time encoded in a UUIDv7, at millisecond
// precision. ok is false if s is not a UUIDv7.
func Time(s string) (t time.Time, ok bool) {
	if !IsV7(s) {
		return time.Time{}, false
	}
	var b [6]byte
	if _, err := hex.Decode(b[:], []byte(s[0:8]+s[9:13])); err != nil {
		return time.Time{}, false
	}
	var ms int64
	for _, v := range b {
		ms = ms<<8 | int64(v)
	}
	return time.UnixMilli(ms).UTC(), true
}
