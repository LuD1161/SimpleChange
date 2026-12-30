package sqlitestore

import (
	"encoding/json"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
)

// TestPruneScaleFile runs one session prune on an existing database file,
// alone in its process, so the process's peak memory is the prune's (plus
// the test binary's own few megabytes). It is skipped unless
// SIMPLE_CHANGE_PRUNE_SCALE_FILE names the file, which the prune changes:
// copy it first. Build one with TestPruneScale (BUILD_ONLY and KEEP).
//
//	SIMPLE_CHANGE_PRUNE_SCALE_FILE=<database file>
//	SIMPLE_CHANGE_PRUNE_SCALE_GROWTH=<SessionPruneOptions.Growth> (optional)
//	SIMPLE_CHANGE_PRUNE_SCALE_CACHE_MB=<page cache, MiB> (default 256, ingest's default)
//	SIMPLE_CHANGE_PRUNE_SCALE_OUT=<file the JSON result is appended to> (optional)
//	SIMPLE_CHANGE_PRUNE_SCALE_MIN_EXPIRED=<SessionPruneOptions.MinExpired> (optional)
//	SIMPLE_CHANGE_PRUNE_SCALE_DRY=1 (optional: plan only, delete nothing)
//	SIMPLE_CHANGE_PRUNE_SCALE_BATCH=<sessions per delete transaction> (optional)
//	SIMPLE_CHANGE_PRUNE_SCALE_PROFILE=<prefix> (optional: <prefix>.cpu and <prefix>.heap, the heap at its largest)
func TestPruneScaleFile(t *testing.T) {
	path := os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_FILE")
	if path == "" {
		t.Skip("set SIMPLE_CHANGE_PRUNE_SCALE_FILE=<database file> to run")
	}
	cacheMB := 256
	if v := os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_CACHE_MB"); v != "" {
		var err error
		if cacheMB, err = strconv.Atoi(v); err != nil {
			t.Fatalf("SIMPLE_CHANGE_PRUNE_SCALE_CACHE_MB: %q", v)
		}
	}
	o := store.SessionPruneOptions{Grace: 24 * time.Hour, DryRun: os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_DRY") != ""}
	if v := os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_MIN_EXPIRED"); v != "" {
		m, err := strconv.ParseFloat(v, 64)
		if err != nil {
			t.Fatalf("SIMPLE_CHANGE_PRUNE_SCALE_MIN_EXPIRED: %v", err)
		}
		o.MinExpired = m
	}
	if v := os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_GROWTH"); v != "" {
		g, err := strconv.ParseFloat(v, 64)
		if err != nil {
			t.Fatalf("SIMPLE_CHANGE_PRUNE_SCALE_GROWTH: %q", v)
		}
		o.Growth = g
	}
	if v := os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_BATCH"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("SIMPLE_CHANGE_PRUNE_SCALE_BATCH: %q", v)
		}
		defer func(b int) { pruneBatch = b }(pruneBatch)
		pruneBatch = n
	}
	d, err := Open(ctx, path, Options{CacheSizeKiB: cacheMB * 1024})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	// A file built by an older binary takes this build's migrations
	// first, as `db migrate` would.
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	prefix := os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_PROFILE")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var peakHeap uint64
	if prefix != "" {
		f, err := os.Create(prefix + ".cpu")
		if err != nil {
			t.Fatal(err)
		}
		if err := pprof.StartCPUProfile(f); err != nil {
			t.Fatal(err)
		}
		defer func() { pprof.StopCPUProfile(); _ = f.Close() }()
		// Keep the heap profile taken when the live heap was largest.
		wg.Add(1)
		go func() {
			defer wg.Done()
			tick := time.NewTicker(2 * time.Second)
			defer tick.Stop()
			for {
				select {
				case <-stop:
					return
				case <-tick.C:
				}
				var ms runtime.MemStats
				runtime.ReadMemStats(&ms)
				if ms.HeapInuse > peakHeap {
					peakHeap = ms.HeapInuse
					if f, err := os.Create(prefix + ".heap"); err == nil {
						_ = pprof.Lookup("heap").WriteTo(f, 0)
						_ = f.Close()
					}
				}
			}
		}()
	}
	wchar := func() int64 {
		b, _ := os.ReadFile("/proc/self/io")
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "wchar: "); ok {
				n, _ := strconv.ParseInt(v, 10, 64)
				return n
			}
		}
		return 0
	}
	w0 := wchar()
	t0 := time.Now()
	st, err := d.PruneSessions(ctx, "o", o)
	took := time.Since(t0)
	written := wchar() - w0
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%v %+v", took.Round(time.Millisecond), st)
	res := map[string]any{"file": path, "cache_mb": cacheMB, "batch": pruneBatch, "growth": o.Growth, "min_expired": o.MinExpired, "took_s": took.Seconds(),
		"stats": st, "peak_rss_bytes": telemetry.PeakRSS(), "peak_heap_inuse_bytes": peakHeap,
		"bytes_written": written,
		"gomaxprocs":    runtime.GOMAXPROCS(0), "num_cpu": runtime.NumCPU(), "go": runtime.Version()}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		res["loadavg_after"] = string(b)
	}
	if out := os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_OUT"); out != "" {
		b, _ := json.Marshal(res)
		f, err := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write(append(b, '\n'))
		_ = f.Close()
	}
}
