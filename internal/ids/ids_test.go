package ids

import (
	"regexp"
	"sort"
	"sync"
	"testing"
	"time"
)

func TestNewFormat(t *testing.T) {
	re := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	for i := 0; i < 1000; i++ {
		id := New()
		if !re.MatchString(id) {
			t.Fatalf("%q is not a canonical UUIDv7", id)
		}
		if !IsV7(id) {
			t.Fatalf("IsV7(%q) = false", id)
		}
	}
}

func TestVersionAndVariantBits(t *testing.T) {
	id := New()
	if id[14] != '7' {
		t.Errorf("version nibble = %c, want 7", id[14])
	}
	if !regexp.MustCompile(`[89ab]`).MatchString(id[19:20]) {
		t.Errorf("variant nibble = %c, want one of 8 9 a b (binary 10xx)", id[19])
	}
}

func TestTimestampEmbedded(t *testing.T) {
	before := time.Now().UnixMilli()
	id := New()
	after := time.Now().UnixMilli()
	got, ok := Time(id)
	if !ok {
		t.Fatalf("Time(%q) not ok", id)
	}
	if ms := got.UnixMilli(); ms < before || ms > after+1 {
		t.Errorf("embedded ms %d outside [%d, %d]", ms, before, after)
	}
}

func fixed(ms int64) func() time.Time { return func() time.Time { return time.UnixMilli(ms) } }

// Many ids inside one millisecond must still sort strictly ascending.
func TestMonotonicWithinMillisecond(t *testing.T) {
	g := &generator{now: fixed(1_700_000_000_000)}
	prev := ""
	for i := 0; i < 10_000; i++ { // more than 4096, so the overflow path runs
		id := g.next()
		if id <= prev {
			t.Fatalf("id %d (%s) is not greater than previous (%s)", i, id, prev)
		}
		prev = id
	}
}

func TestClockGoingBackwardsKeepsOrder(t *testing.T) {
	now := int64(1_700_000_000_000)
	g := &generator{now: func() time.Time { return time.UnixMilli(now) }}
	a := g.next()
	now -= 5000
	b := g.next()
	if b <= a {
		t.Fatalf("id after clock step back (%s) must sort after %s", b, a)
	}
}

func TestCounterOverflowAdvancesTimestamp(t *testing.T) {
	g := &generator{now: fixed(1_700_000_000_000), lastMs: 1_700_000_000_000, seq: 0xfff}
	id := g.next()
	got, _ := Time(id)
	if got.UnixMilli() != 1_700_000_000_001 {
		t.Errorf("timestamp = %d, want one ms later", got.UnixMilli())
	}
	if id[14:18] != "7000" {
		t.Errorf("counter did not reset: %s", id[14:18])
	}
}

func TestSortsByTime(t *testing.T) {
	now := int64(1_700_000_000_000)
	g := &generator{now: func() time.Time { return time.UnixMilli(now) }}
	var got []string
	for i := 0; i < 50; i++ {
		now += 3
		got = append(got, g.next())
	}
	if !sort.StringsAreSorted(got) {
		t.Error("ids created at increasing times do not sort in creation order")
	}
}

func TestConcurrentUnique(t *testing.T) {
	const workers, each = 8, 2000
	var mu sync.Mutex
	seen := make(map[string]struct{}, workers*each)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			local := make([]string, each)
			for i := range local {
				local[i] = New()
			}
			mu.Lock()
			for _, id := range local {
				seen[id] = struct{}{}
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(seen) != workers*each {
		t.Fatalf("got %d unique ids, want %d", len(seen), workers*each)
	}
}

func TestIsV7Rejects(t *testing.T) {
	for _, s := range []string{
		"",
		"0192f3a4-0000-4000-8000-000000000001", // version 4
		"0192f3a4-0000-7000-c000-000000000001", // wrong variant
		"0192F3A4-0000-7000-8000-000000000001", // uppercase
		"0192f3a40000-7000-8000-000000000001x", // misplaced hyphen
		"0192f3a4-0000-7000-8000-00000000000g", // not hex
	} {
		if IsV7(s) {
			t.Errorf("IsV7(%q) = true", s)
		}
		if _, ok := Time(s); ok {
			t.Errorf("Time(%q) ok", s)
		}
	}
}

func BenchmarkNew(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = New()
	}
}
