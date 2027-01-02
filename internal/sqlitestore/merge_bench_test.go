package sqlitestore

import (
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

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

// Session merge fixture: parts stores of one synthetic day, each covering
// 24h/parts and holding sessionsPerPart STS sessions and changesPerPart
// changes that use them. 85% of sessions are assume-role sessions called by
// one of 50 IAM users (a shared caller string), 10% are chained from the
// previous session (an inline caller with an access key) and 5% are web
// identity sessions; 5% have an event id that is not a UUID. Every part
// after the first repeats the last 1% of the previous part's sessions, one
// in five of them with a later expiry, so the merge meets identical and
// changed copies of the same session. The same seed gives the same stores.
type mergeSessionFixture struct {
	parts, sessionsPerPart, changesPerPart int
	seed                                   uint64
}

var mergeSessionDay = time.Date(2026, 10, 25, 0, 0, 0, 0, time.UTC)

func (f mergeSessionFixture) session(part, i int) timeline.Session {
	window := 24 * time.Hour / time.Duration(f.parts)
	issued := mergeSessionDay.Add(time.Duration(part)*window + time.Duration(i)*window/time.Duration(f.sessionsPerPart))
	r := rand.New(rand.NewPCG(f.seed, uint64(part)<<32|uint64(i)))
	id := fmt.Sprintf("%08x-%04x-4000-8000-%012x", part, i>>16, i)
	if i%20 == 7 {
		id = fmt.Sprintf("synthetic-event-%d-%d", part, i)
	}
	roleN := r.IntN(200)
	name := fmt.Sprintf("session-%d-%d", part, i)
	s := timeline.Session{Tenant: "111111111111", EventID: id, Kind: timeline.SessionAssumeRole,
		AccessKeyID: fmt.Sprintf("ASIAEXAMPLE%d%08d", part, i), IssuedAt: issued, Expires: issued.Add(time.Hour),
		RoleARN: fmt.Sprintf("arn:aws:iam::111111111111:role/example-role-%03d", roleN), SessionName: name,
		SessionARN: fmt.Sprintf("arn:aws:sts::111111111111:assumed-role/example-role-%03d/%s", roleN, name),
		Caller:     timeline.Actor{SourceIdentity: fmt.Sprintf("arn:aws:iam::111111111111:user/example-user-%02d", r.IntN(50)), Type: "IAMUser"}}
	switch {
	case i%20 == 3:
		s.Kind, s.Provider = timeline.SessionWebIdentity, "arn:aws:iam::111111111111:oidc-provider/oidc.example.com/id/EXAMPLE"
		s.Subject, s.Caller = fmt.Sprintf("system:serviceaccount:example:sa-%02d", r.IntN(40)), timeline.Actor{}
	case i%10 == 5 && i > 0:
		prev := f.session(part, i-1)
		s.Caller = timeline.Actor{SourceIdentity: prev.SessionARN, Type: "AssumedRole", AccessKeyID: prev.AccessKeyID}
	}
	return s
}

// write fills d with part's sessions and changes.
func (f mergeSessionFixture) write(tb testing.TB, d *DB, part int) {
	tb.Helper()
	ctx := context.Background()
	var ss []timeline.Session
	if part > 0 {
		for i := f.sessionsPerPart - f.sessionsPerPart/100; i < f.sessionsPerPart; i++ {
			s := f.session(part-1, i)
			if i%5 == 0 {
				s.Expires = s.Expires.Add(30 * time.Minute)
			}
			ss = append(ss, s)
		}
	}
	for i := range f.sessionsPerPart {
		ss = append(ss, f.session(part, i))
	}
	for start := 0; start < len(ss); start += 1000 {
		batch := ss[start:min(start+1000, len(ss))]
		key := timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: batch[0].Tenant, EventID: batch[0].EventID}
		if _, err := d.ReplaceEvents(ctx, []store.EventBatch{{Key: key, SessionsOnly: true, Sessions: batch}}); err != nil {
			tb.Fatal(err)
		}
	}
	r := rand.New(rand.NewPCG(f.seed, uint64(part)<<32|0xffffffff))
	batch := make([]store.EventBatch, 0, 500)
	for i := range f.changesPerPart {
		s := ss[r.IntN(len(ss))]
		row := storetest.Row("111111111111", fmt.Sprintf("change-%d-%06d", part, i), fmt.Sprintf("resource-%d-%06d", part, i), 0)
		row.OccurredAt = s.IssuedAt.Add(time.Duration(r.IntN(3000)) * time.Second)
		row.ObservedAt = mergeSessionDay
		row.Actor = timeline.Actor{SourceIdentity: s.SessionARN, Type: "AssumedRole", AccessKeyID: s.AccessKeyID}
		batch = append(batch, store.EventBatch{Key: row.EventKey(), Version: row.NormalizerVersion, Rows: []timeline.Row{row}})
		if len(batch) == cap(batch) || i == f.changesPerPart-1 {
			if _, err := d.ReplaceEvents(ctx, batch); err != nil {
				tb.Fatal(err)
			}
			batch = batch[:0]
		}
	}
}

// mergeSessions200k is the benchmark's shape: 4 parts of 50,000 sessions
// and 4,615 changes each (18,460 changes, 200,000 sessions plus 1,500
// repeated ones).
var mergeSessions200k = mergeSessionFixture{parts: 4, sessionsPerPart: 50_000, changesPerPart: 4_615, seed: 1}

// BenchmarkMergeFromSessions200k merges the four-part session fixture into
// an empty store with the ingest cache settings db merge uses. Building the
// parts is outside the timer. It reports the session selection and
// session write phases (MergeResult) beside the total.
func BenchmarkMergeFromSessions200k(b *testing.B) {
	ctx := context.Background()
	f := mergeSessions200k
	if n, err := strconv.Atoi(os.Getenv("SIMPLE_CHANGE_MERGE_BENCH_SESSIONS")); err == nil && n > 0 {
		f.sessionsPerPart = n
	}
	srcs := make([]*DB, f.parts)
	for p := range f.parts {
		srcs[p] = migrated(b, nil)
		f.write(b, srcs[p], p)
	}
	b.ResetTimer()
	for range b.N {
		b.StopTimer()
		dst0 := migrated(b, nil)
		path := dst0.path
		dst0.Close()
		dst, err := Open(ctx, path, Options{CacheSizeKiB: 256 * 1024, WalAutoCheckpointPages: 65536})
		if err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		res, err := dst.MergeFrom(ctx, srcs, 1000, 0)
		b.StopTimer()
		if err != nil {
			b.Fatal(err)
		}
		dst.Close()
		b.ReportMetric(float64(res.Sessions), "sessions/op")
		b.ReportMetric(float64(res.SessionSelect.Milliseconds()), "select-ms/op")
		b.ReportMetric(float64(res.SessionCopy.Milliseconds()), "copy-ms/op")
	}
}

// TestWriteMergeSessionFixture writes the benchmark's four parts and an
// empty destination, migrated, into $SIMPLE_CHANGE_MERGE_FIXTURE_DIR, for
// timing the db merge command itself. Skipped when the variable is unset.
func TestWriteMergeSessionFixture(t *testing.T) {
	dir := os.Getenv("SIMPLE_CHANGE_MERGE_FIXTURE_DIR")
	if dir == "" {
		t.Skip("set SIMPLE_CHANGE_MERGE_FIXTURE_DIR to write the merge fixture")
	}
	f := mergeSessions200k
	open := func(name string) *DB {
		d, err := Open(context.Background(), filepath.Join(dir, name), Options{Create: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Migrate(context.Background()); err != nil {
			t.Fatal(err)
		}
		return d
	}
	open("dest.db").Close()
	for p := range f.parts {
		d := open(fmt.Sprintf("part-%d.db", p+1))
		f.write(t, d, p)
		d.Close()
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
