package sqlitestore

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// BenchmarkMergeFrom18k measures a merge of a repeatable synthetic part into
// an empty SQLite store. Setup is outside the timer. It reports database
// growth, WAL size, and process write bytes when Linux exposes /proc/self/io.
func BenchmarkMergeFrom18k(b *testing.B) {
	const count = 18_461
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		opts Options
	}{
		{name: "sqlite-defaults"},
		{name: "ingest-cache", opts: Options{CacheSizeKiB: 256 * 1024, WalAutoCheckpointPages: 65536}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			for range b.N {
				b.StopTimer()
				dst0 := migrated(b, nil)
				dstPath := dst0.path
				dst0.Close()
				dst, err := Open(ctx, dstPath, tc.opts)
				if err != nil {
					b.Fatal(err)
				}
				before, err := os.Stat(dstPath)
				if err != nil {
					b.Fatal(err)
				}
				src := migrated(b, nil)
				for start := 0; start < count; start += 500 {
					end := start + 500
					if end > count {
						end = count
					}
					batch := make([]store.EventBatch, 0, end-start)
					for i := start; i < end; i++ {
						id := fmt.Sprintf("event-%06d", i)
						row := storetest.Row("o", id, fmt.Sprintf("resource-%06d", i), i)
						batch = append(batch, store.EventBatch{Key: timeline.EventKey{Org: "o", Source: row.Source, Tenant: row.SourceTenant, EventID: row.SourceEventID},
							Version: row.NormalizerVersion, Rows: []timeline.Row{row}})
					}
					if _, err := src.ReplaceEvents(ctx, batch); err != nil {
						b.Fatal(err)
					}
				}

				writesBefore, hasWriteMetric := processWriteBytes()
				b.StartTimer()
				res, err := dst.MergeFrom(ctx, []*DB{src}, 1000, 0)
				b.StopTimer()
				if err != nil {
					b.Fatal(err)
				}
				if res.Events != count || res.Rows != count {
					b.Fatalf("merge result = %+v, want %d events and rows", res, count)
				}
				wal, err := os.Stat(dstPath + "-wal")
				if err != nil {
					b.Fatal(err)
				}
				walBytes := wal.Size()
				src.Close()
				dst.Close()
				after, err := os.Stat(dstPath)
				if err != nil {
					b.Fatal(err)
				}
				b.ReportMetric(float64(walBytes), "wal-B/op")
				b.ReportMetric(float64(after.Size()-before.Size()), "db-growth-B/op")
				if writesAfter, ok := processWriteBytes(); hasWriteMetric && ok && writesAfter >= writesBefore {
					b.ReportMetric(float64(writesAfter-writesBefore), "write-B/op")
				}
			}
		})
	}
}

func processWriteBytes() (uint64, bool) {
	b, err := os.ReadFile("/proc/self/io")
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if value, ok := strings.CutPrefix(line, "wchar:"); ok {
			n, err := strconv.ParseUint(strings.TrimSpace(value), 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}
