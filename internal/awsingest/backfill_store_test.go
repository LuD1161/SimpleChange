package awsingest

import (
	"context"
	"sync"
	"testing"
	"time"
)

// fakeStore is a StoreWriter test double: it records every page it is handed
// per scope, and can be told to report a resume position or that scopes are
// already done.
type fakeStore struct {
	mu       sync.Mutex
	pages    map[string][]pageRec
	resumeTo time.Time // reported for every scope when non-zero
	allDone  bool      // Resume reports every scope done
}

type pageRec struct {
	raw    [][]byte
	oldest time.Time
	done   bool
}

func newFakeStore() *fakeStore { return &fakeStore{pages: map[string][]pageRec{}} }

func (f *fakeStore) Resume(_ context.Context, _ string) (time.Time, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.resumeTo, f.allDone, nil
}

func (f *fakeStore) Page(_ context.Context, scope string, raw [][]byte, oldest time.Time, done bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := make([][]byte, len(raw))
	copy(cp, raw)
	f.pages[scope] = append(f.pages[scope], pageRec{raw: cp, oldest: oldest, done: done})
	return nil
}

func (f *fakeStore) scopes() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.pages))
	for s := range f.pages {
		out = append(out, s)
	}
	return out
}

func TestStoreModeWritesPagesAndCursor(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	newest := clock.t                        // captured before Run advances the fake clock
	mgmt := makeEvents("mgmt", 120, clock.t) // 3 pages of 50/50/20
	fake := &fakeLookup{pagesByAttr: map[string][]fakePage{
		"false":      paginate(mgmt),
		"AssumeRole": paginate(makeEvents("sts", 30, clock.t)),
	}}
	store := newFakeStore()

	b := NewStore(testConfig(clock), func(string) Lookup { return fake }, store)
	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	mgmtScope := testAccount + "/us-east-1/" + classManagement
	pages := store.pages[mgmtScope]
	if len(pages) != 3 {
		t.Fatalf("management pages = %d, want 3", len(pages))
	}
	// Every management event reached the store exactly once, newest first.
	var got int
	for _, p := range pages {
		got += len(p.raw)
	}
	if got != 120 {
		t.Fatalf("management events written = %d, want 120", got)
	}
	// Only the last page is marked done, and the cursor's oldest never moves
	// backward in time as pages advance (it tracks the earliest event seen).
	last := time.Time{}
	for i, p := range pages {
		wantDone := i == len(pages)-1
		if p.done != wantDone {
			t.Fatalf("page %d done = %v, want %v", i, p.done, wantDone)
		}
		if i > 0 && p.oldest.After(last) {
			t.Fatalf("page %d oldest %s moved later than previous %s", i, p.oldest, last)
		}
		last = p.oldest
	}
	// The final cursor oldest is the earliest management event's time.
	wantOldest := newest.Add(-119 * time.Minute).UTC()
	if fin := pages[len(pages)-1].oldest; !fin.Equal(wantOldest) {
		t.Fatalf("final oldest = %s, want %s", fin, wantOldest)
	}
	// Streams with no recorded pages still commit one empty, done page so their
	// cursor records completion (e.g. AssumeRoleWithSAML).
	emptyScope := testAccount + "/us-east-1/sts-AssumeRoleWithSAML"
	ep := store.pages[emptyScope]
	if len(ep) != 1 || len(ep[0].raw) != 0 || !ep[0].done {
		t.Fatalf("empty stream pages = %+v, want one empty done page", ep)
	}
}

func TestStoreModeSkipsDoneStreams(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	fake := &fakeLookup{pagesByAttr: map[string][]fakePage{
		"false": paginate(makeEvents("mgmt", 60, clock.t)),
	}}
	store := newFakeStore()
	store.allDone = true

	b := NewStore(testConfig(clock), func(string) Lookup { return fake }, store)
	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}

	if got := store.scopes(); len(got) != 0 {
		t.Fatalf("pages written for done streams: %v, want none", got)
	}
	if n := fake.callsFor("false"); n != 0 {
		t.Fatalf("LookupEvents called %d times for a done stream, want 0", n)
	}
	if got := b.Stats().StoreSkipped.Load(); got != int64(streamsPerRegion) {
		t.Fatalf("StoreSkipped = %d, want %d", got, streamsPerRegion)
	}
}

func TestStoreModeResumeCountsStream(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)}
	fake := &fakeLookup{pagesByAttr: map[string][]fakePage{
		"false": paginate(makeEvents("mgmt", 60, clock.t)),
	}}
	store := newFakeStore()
	// A saved position earlier than the window end resumes every stream.
	store.resumeTo = clock.t.Add(-24 * time.Hour)

	b := NewStore(testConfig(clock), func(string) Lookup { return fake }, store)
	if err := b.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := b.Stats().StoreResumed.Load(); got != int64(streamsPerRegion) {
		t.Fatalf("StoreResumed = %d, want %d", got, streamsPerRegion)
	}
	// The management stream still delivered its events from the resume point.
	mgmtScope := testAccount + "/us-east-1/" + classManagement
	if len(store.pages[mgmtScope]) == 0 {
		t.Fatalf("resumed management stream wrote no pages")
	}
}
