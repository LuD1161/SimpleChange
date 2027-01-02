package attrib

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// peakHeapDuring runs fn while a goroutine samples HeapAlloc every 1 ms and
// returns the highest value seen.
func peakHeapDuring(fn func() error) (uint64, error) {
	runtime.GC()
	var peak atomic.Uint64
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				close(done)
				return
			default:
			}
			runtime.ReadMemStats(&m)
			if m.HeapAlloc > peak.Load() {
				peak.Store(m.HeapAlloc)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	err := fn()
	close(stop)
	<-done
	return peak.Load(), err
}

// TestRefillMemoryScale measures the peak heap of a late refill on a
// synthetic store: 150,000 changes of part A are filled; 20,000 changes of
// part B, 300,000 extra sessions and a Reopens hook reopening part A's key
// links arrive; the next Update refills by the default thresholds. It is
// skipped unless SIMPLE_CHANGE_REFILL_MEM=1.
//
//	SIMPLE_CHANGE_REFILL_MEM=1 \
//	SIMPLE_CHANGE_REFILL_MEM_CHANGES=150000 \
//	SIMPLE_CHANGE_REFILL_MEM_CHANGES_B=20000 \
//	SIMPLE_CHANGE_REFILL_MEM_SESSIONS=300000 \
//	go test ./internal/attrib -run TestRefillMemoryScale -v
//
// The fixture is synthetic: fixed-hash UUID event ids, account numbers
// 111111111111 and 222222222222, ASIAEXAMPLE access keys.
func TestRefillMemoryScale(t *testing.T) {
	if os.Getenv("SIMPLE_CHANGE_REFILL_MEM") == "" {
		t.Skip("set SIMPLE_CHANGE_REFILL_MEM=1 to run")
	}
	changes, _ := strconv.Atoi(os.Getenv("SIMPLE_CHANGE_REFILL_MEM_CHANGES"))
	if changes <= 0 {
		changes = 150_000
	}
	changesB, _ := strconv.Atoi(os.Getenv("SIMPLE_CHANGE_REFILL_MEM_CHANGES_B"))
	if changesB <= 0 {
		changesB = 20_000
	}
	extraSessions, _ := strconv.Atoi(os.Getenv("SIMPLE_CHANGE_REFILL_MEM_SESSIONS"))
	if extraSessions <= 0 {
		extraSessions = 300_000
	}
	path := filepath.Join(t.TempDir(), "refill.db")
	d, err := sqlitestore.Open(ctx, path, sqlitestore.Options{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	scalePart(t, d, "111111111111", changes, 0)
	fillStart := time.Now()
	fillPeak, err := peakHeapDuring(func() error {
		_, err := Update(ctx, d, d, "o", UpdateOptions{})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	fillA := time.Since(fillStart)
	scalePart(t, d, "222222222222", changesB, 0)
	addRefillExtraSessions(t, d, "222222222222", extraSessions)
	// Reopen a key link of the first part (one per ten calls): with part B
	// below the early-refill share, only these reopened answers push the
	// pending count over the refill threshold (a late refill).
	partAKeys := make([]store.Link, 0, changes/10+1)
	for i := 0; i < changes; i += 10 {
		partAKeys = append(partAKeys, store.Link{Kind: store.LinkAccessKey, Value: fmt.Sprintf("ASIAEXAMPLE1%07d", i/10)})
	}
	if err := d.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	// A copy of the same store times ResetAnswers alone.
	copyPath := path + ".resetcopy"
	if b, err := os.ReadFile(path); err == nil {
		if err := os.WriteFile(copyPath, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cp, err := sqlitestore.Open(ctx, copyPath, sqlitestore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	resetStart := time.Now()
	if err := cp.ResetAnswers(ctx, "o"); err != nil {
		t.Fatal(err)
	}
	resetB := time.Since(resetStart)
	fillBStart := time.Now()
	if _, err := fill(ctx, cp, cp, "o", Config{}, nil, ModeRefill, UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	fillB := time.Since(fillBStart)
	cp.Close()

	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	updateStart := time.Now()
	var res UpdateResult
	refillPeak, err := peakHeapDuring(func() error {
		var err error
		res, err = Update(ctx, d, d, "o", UpdateOptions{Reopens: func(context.Context, string, int64, int64) ([]store.Link, error) {
			return partAKeys, nil
		}})
		return err
	})
	updateB := time.Since(updateStart)
	if err != nil {
		t.Fatal(err)
	}
	var after runtime.MemStats
	runtime.ReadMemStats(&after)
	if res.Mode != ModeRefill {
		t.Fatalf("mode %s, want refill", res.Mode)
	}
	t.Logf("changes=%d changesB=%d extra_sessions=%d fillA=%v resetB=%v fillB=%v updateB=%v mode=%s answers=%d pending=%d reopened=%d first_fill_peak_mb=%.1f refill_peak_mb=%.1f total_alloc_mb=%.1f",
		changes, changesB, extraSessions, fillA.Round(time.Millisecond), resetB.Round(time.Millisecond), fillB.Round(time.Millisecond),
		updateB.Round(time.Millisecond), res.Mode, res.Attributed, res.Pending, res.ReopenedExisting,
		float64(fillPeak)/(1<<20), float64(refillPeak)/(1<<20), float64(after.TotalAlloc-base.TotalAlloc)/(1<<20))
}

// addRefillExtraSessions stores n additional AssumeRole sessions that no
// call references, as a merge can bring large session tables into a store.
func addRefillExtraSessions(t *testing.T, d *sqlitestore.DB, tenant string, n int) {
	t.Helper()
	b := make([]store.EventBatch, 0, 500)
	flush := func() {
		if len(b) == 0 {
			return
		}
		if _, err := d.ReplaceEvents(ctx, b); err != nil {
			t.Fatal(err)
		}
		b = b[:0]
	}
	at := t0.Add(time.Hour)
	for i := 0; i < n; i++ {
		key := fmt.Sprintf("ASIAEXTRA%s%08d", tenant[:1], i)
		arn := "arn:aws:sts::" + tenant + ":assumed-role/deploy/x-" + key
		s := timeline.Session{Tenant: tenant, EventID: fmt.Sprintf("xs-%s-%d", tenant, i), Kind: timeline.SessionAssumeRole,
			AccessKeyID: key, RoleARN: "arn:aws:iam::" + tenant + ":role/deploy", SessionName: "x-" + key, SessionARN: arn,
			IssuedAt: at.Add(time.Duration(i) * time.Millisecond), Expires: at.Add(time.Hour),
			Caller: timeline.Actor{Type: "IAMUser", SourceIdentity: carol, AccessKeyID: "AKIAEXAMPLECAROL0001"}}
		b = append(b, store.EventBatch{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: tenant, EventID: s.EventID},
			SessionsOnly: true, Sessions: []timeline.Session{s}})
		if len(b) >= 500 {
			flush()
		}
	}
	flush()
}
