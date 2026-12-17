package ingest

import (
	"math"
	"math/rand/v2"
	"slices"
	"sort"
	"testing"
	"time"
)

// The set must answer exactly what the sorted list of every eventTime it
// replaced answered: span (from, to, widest gap) up to a cut, and the
// nearest second on either side of a time.
func TestSecondsMatchSortedList(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	base := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	cases := map[string][]int64{}
	// Dense: enough seconds in one chunk to turn it into a bitmap.
	var dense []int64
	for i := range 3 * chunkListMax {
		dense = append(dense, base+int64(i*7%chunkSpan))
	}
	cases["dense"] = dense
	// Sparse over years, out of order, with repeats and a stray far time.
	var sparse []int64
	for range 2000 {
		sparse = append(sparse, base+rng.Int64N(3*365*86400))
	}
	sparse = append(sparse, sparse[:50]...)
	sparse = append(sparse, -86400, 4102444800)
	cases["sparse"] = sparse
	cases["one"] = []int64{base}

	for name, ts := range cases {
		t.Run(name, func(t *testing.T) {
			s := newSeconds()
			for _, x := range ts {
				s.add(x)
			}
			ref := slices.Clone(ts)
			slices.Sort(ref)
			cuts := []int64{math.MaxInt64, ref[0] - 1, ref[0], ref[len(ref)/2], ref[len(ref)-1]}
			for _, cut := range cuts {
				got, ok := s.span(cut)
				var clipped []int64
				for _, x := range ref {
					if x <= cut {
						clipped = append(clipped, x)
					}
				}
				want, wantOK := tenantSpanOf(clipped)
				if ok != wantOK || got != want {
					t.Fatalf("span(%d) = %+v %v, want %+v %v", cut, got, ok, want, wantOK)
				}
			}
			v := s.sorted()
			probes := []int64{math.MinInt64 / 2, ref[0] - 1, ref[0], ref[len(ref)-1], ref[len(ref)-1] + 1, math.MaxInt64}
			for range 200 {
				probes = append(probes, ref[rng.IntN(len(ref))]+rng.Int64N(5)-2)
			}
			for _, x := range probes {
				i := sort.Search(len(ref), func(i int) bool { return ref[i] > x })
				got, ok := v.firstAfter(x)
				if ok != (i < len(ref)) || (ok && got != ref[i]) {
					t.Fatalf("firstAfter(%d) = %d %v", x, got, ok)
				}
				j := sort.Search(len(ref), func(i int) bool { return ref[i] >= x })
				got, ok = v.lastBefore(x)
				if ok != (j > 0) || (ok && got != ref[j-1]) {
					t.Fatalf("lastBefore(%d) = %d %v", x, got, ok)
				}
			}
		})
	}
}

// tenantSpanOf is the reference: the computation the set replaced.
func tenantSpanOf(ts []int64) (tenantSpan, bool) {
	if len(ts) == 0 {
		return tenantSpan{}, false
	}
	var widest int64
	for i := 1; i < len(ts); i++ {
		widest = max(widest, ts[i]-ts[i-1])
	}
	return tenantSpan{from: time.Unix(ts[0], 0).UTC(), to: time.Unix(ts[len(ts)-1], 0).UTC(), widest: time.Duration(widest) * time.Second}, true
}

func TestSecondsMergeAndEmpty(t *testing.T) {
	var none *seconds
	if !none.empty() || !newSeconds().empty() {
		t.Error("nil and new sets are empty")
	}
	none.each(func(int64) bool { t.Error("nil set has seconds"); return false })
	a, b := newSeconds(), newSeconds()
	for i := int64(0); i < 10; i++ {
		a.add(i * 100000)
		b.add(i*100000 + 1)
		b.add(i * 100000) // repeats a's second
	}
	a.merge(b)
	var got []int64
	a.each(func(t int64) bool { got = append(got, t); return true })
	if len(got) != 20 || !slices.IsSorted(got) {
		t.Errorf("merged %v", got)
	}
	// Stopping early stops inside a bitmap chunk too.
	d := newSeconds()
	for i := range int64(chunkListMax + 10) {
		d.add(i)
	}
	n := 0
	d.each(func(int64) bool { n++; return n < 3 })
	if n != 3 {
		t.Errorf("each did not stop: %d", n)
	}
}

// Ten times the events over the same span must not cost ten times the
// memory: the set holds each second once, in at most 8 KiB per chunk.
func TestSecondsSizeFollowsSpan(t *testing.T) {
	s := newSeconds()
	const span = 30 * 86400
	for i := range int64(2_000_000) {
		s.add(i * 7 % span)
	}
	bitmaps := 0
	for _, c := range s.chunks {
		if c.bits != nil {
			bitmaps++
		} else if len(c.list) > chunkListMax {
			t.Fatal("list chunk over its limit")
		}
	}
	if want := span/chunkSpan + 1; len(s.chunks) != want || bitmaps != want {
		t.Errorf("chunks %d (bitmaps %d), want %d", len(s.chunks), bitmaps, want)
	}
}
