package attrib

import (
	"fmt"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/timeline"
)

func TestPendingTrackerHashMatchesKeys(t *testing.T) {
	mk := func(i int) timeline.EventKey {
		return timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: "111111111111",
			EventID: fmt.Sprintf("e%06d", i)}
	}
	for _, hashAfterRows := range []bool{false, true} {
		t.Run(fmt.Sprintf("hashAfterRows=%v", hashAfterRows), func(t *testing.T) {
			hk := newHashKey()
			plain := newPendingTracker("o", hk)
			hashed := newPendingTracker("o", hk)
			resP := &UpdateResult{Reopened: map[string]int{}}
			resH := &UpdateResult{Reopened: map[string]int{}}
			for i := 0; i < 50; i++ {
				plain.addNew(mk(i))
				hashed.addNew(mk(i))
			}
			if hashAfterRows {
				hashed.hashKeys()
			}
			// Reopen some new keys (not counted), some existing keys twice
			// from different link kinds, and more after switching to hashes.
			for i := 0; i < 50; i++ {
				if plain.reopen(mk(i)) {
					resP.Reopened["K"]++
				}
				if hashed.reopen(mk(i)) {
					resH.Reopened["K"]++
				}
			}
			for i := 40; i < 80; i++ {
				if i == 60 && !hashed.hashed {
					hashed.hashKeys()
				}
				if plain.reopen(mk(i)) {
					resP.Reopened["A"]++
				}
				if hashed.reopen(mk(i)) {
					resH.Reopened["A"]++
				}
				if plain.reopen(mk(i)) {
					resP.Reopened["A"]++
				}
				if hashed.reopen(mk(i)) {
					resH.Reopened["A"]++
				}
			}
			if plain.count() != hashCount(hashed) || plain.newCount != hashed.newCount || plain.reopenedCount != hashed.reopenedCount {
				t.Errorf("counts plain %d new %d reopened %d, hashed %d/%d/%d", plain.count(), plain.newCount, plain.reopenedCount,
					hashed.count(), hashed.newCount, hashed.reopenedCount)
			}
			for _, k := range []string{"K", "A"} {
				if resP.Reopened[k] != resH.Reopened[k] {
					t.Errorf("reopened[%s] plain %d, hashed %d", k, resP.Reopened[k], resH.Reopened[k])
				}
			}
			// Keys returned for the incremental path survive the encoding.
			keys := sliceKeys(plain.eventKeys())
			for i := 0; i < 80; i++ {
				if !keys[mk(i)] {
					t.Errorf("pending key %d missing", i)
				}
			}
			if len(keys) != 80 {
				t.Errorf("decoded %d keys, want 80", len(keys))
			}
		})
	}
}

func hashCount(p *pendingTracker) int { return p.count() }

func sliceKeys(ks []timeline.EventKey) map[timeline.EventKey]bool {
	m := make(map[timeline.EventKey]bool, len(ks))
	for _, k := range ks {
		m[k] = true
	}
	return m
}

func TestLinkSetAndSessionLinkSetGrow(t *testing.T) {
	hk := newHashKey()
	var s linkSet
	for i := 0; i < 5000; i++ {
		h := hk.hashParts("K", fmt.Sprint(i))
		if !s.add(h) || s.add(h) {
			t.Fatalf("linkSet add %d wrong", i)
		}
		if !s.contains(h) {
			t.Fatalf("linkSet lost %d", i)
		}
	}
	var ss sessionLinkSet
	const n = 3000
	for i := 0; i < n; i++ {
		h := hk.hashParts("A", fmt.Sprint(i))
		if existed, update, prev := ss.begin(h, int64(100+i)); existed || !update || prev != 0 {
			t.Fatalf("first begin %d = %v/%v/%d", i, existed, update, prev)
		}
	}
	// Every entry survived the growth from 1024 slots, keeps its bound, and
	// a later bound is rejected.
	for i := 0; i < n; i++ {
		h := hk.hashParts("A", fmt.Sprint(i))
		if existed, update, prev := ss.begin(h, int64(200+i)); !existed || update || prev != int64(100+i) {
			t.Fatalf("later begin %d = %v/%v/%d", i, existed, update, prev)
		}
	}
	// An earlier bound asks for one more query and returns the stored bound.
	h := hk.hashParts("A", fmt.Sprint(1500))
	if existed, update, prev := ss.begin(h, 50); !existed || !update || prev != 100+1500 {
		t.Fatalf("earlier begin = %v/%v/%d", existed, update, prev)
	}
	if existed, update, prev := ss.begin(h, 60); !existed || update || prev != 50 {
		t.Fatalf("after earlier update = %v/%v/%d", existed, update, prev)
	}
	if existed, update, _ := ss.begin(h, 10); !existed || !update {
		t.Fatalf("second earlier begin = %v/%v", existed, update)
	}
}

// A tracker already in hashed mode accepts new keys, counts them once, and
// decodes multi-byte length prefixes for long event fields.
func TestPendingTrackerHashedAddNewAndLongKey(t *testing.T) {
	p := newPendingTracker("o", newHashKey())
	p.hashKeys()
	long := timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: strings.Repeat("1", 140),
		EventID: strings.Repeat("e", 200)}
	p.addNew(long)
	p.addNew(long)
	if p.count() != 1 || p.newCount != 1 || p.reopenedCount != 0 {
		t.Fatalf("hashed addNew: %+v", p)
	}
	if p.reopen(long) {
		t.Error("a new key must not count as reopened")
	}
	other := long
	other.EventID += "x"
	if !p.reopen(other) || p.reopenedCount != 1 || p.count() != 2 {
		t.Fatalf("hashed reopen other: %+v", p)
	}
	enc := answerKeyString(long)
	if got, ok := decodeAnswerKey("o", enc); !ok || got != long {
		t.Fatalf("decode long key = %+v ok=%v", got, ok)
	}
	if _, ok := decodeAnswerKey("o", "\x02ab"); ok {
		t.Error("truncated key decoded")
	}
}

func TestPendingCountsReopenDoesNotChangeState(t *testing.T) {
	p := newPendingTracker("o", newHashKey())
	old := timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: "111111111111", EventID: "old"}
	newK := old
	newK.EventID = "new"
	other := old
	other.EventID = "other"
	p.addNew(newK)
	p.reopen(old)
	if p.countsReopen(newK) || !p.countsReopen(old) || !p.countsReopen(other) {
		t.Errorf("map countsReopen wrong")
	}
	before := p.count()
	first := p.countsReopen(other)
	if p.countsReopen(other) != first || p.count() != before {
		t.Errorf("countsReopen changed state")
	}
	p.hashKeys()
	if p.countsReopen(newK) || !p.countsReopen(old) || !p.countsReopen(other) {
		t.Errorf("hashed countsReopen wrong")
	}
}
