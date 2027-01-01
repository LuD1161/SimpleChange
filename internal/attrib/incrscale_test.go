package attrib

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// The stored-answer scale harness: what `timeline attribute` pays after
// a large share of the store arrived since the last run (a `db merge` of
// a second part, or a long ingest between runs). It is skipped unless
// SIMPLE_CHANGE_ATTR_SCALE is set:
//
//	SIMPLE_CHANGE_ATTR_SCALE=<changes per part>
//	SIMPLE_CHANGE_ATTR_SCALE_DIR=<directory for the file> (default: the test's temp dir)
//	SIMPLE_CHANGE_ATTR_SCALE_OUT=<file the JSON result is appended to> (optional)
//	SIMPLE_CHANGE_ATTR_SCALE_B=<changes in part B> (optional, default: as part A)
//
// It stores part A (account 111111111111), fills the answers, stores part
// B (account 222222222222, the same hours, so the parts interleave in
// event order) and times the update that follows: part B is half of the
// store. Each part has one AssumeRole session per ten calls, every call
// signed by its session's key. Event ids are random-looking UUIDs, as
// CloudTrail's are, so lookups by event id land on scattered pages. The
// data is synthetic (invented keys, ids derived from a fixed hash).
//
// The store is built with ingest's 256 MiB page cache, then reopened
// with the options `timeline attribute` uses (SQLite's default cache) for
// the timed update. With SIMPLE_CHANGE_ATTR_SCALE_SNAPSHOT=<file> the
// built store (before the update) is saved there, or, when the file
// exists, copied instead of built, so two builds time the same input.
func TestAttrScale(t *testing.T) {
	spec := os.Getenv("SIMPLE_CHANGE_ATTR_SCALE")
	if spec == "" {
		t.Skip("set SIMPLE_CHANGE_ATTR_SCALE=<changes per part> to run")
	}
	n, err := strconv.Atoi(spec)
	if err != nil || n < 10 {
		t.Fatalf("SIMPLE_CHANGE_ATTR_SCALE: %q", spec)
	}
	nb := n
	if v := os.Getenv("SIMPLE_CHANGE_ATTR_SCALE_B"); v != "" {
		if nb, err = strconv.Atoi(v); err != nil || nb < 1 {
			t.Fatalf("SIMPLE_CHANGE_ATTR_SCALE_B: %q", v)
		}
	}
	dir := os.Getenv("SIMPLE_CHANGE_ATTR_SCALE_DIR")
	if dir == "" {
		dir = t.TempDir()
	}
	path := filepath.Join(dir, "attr-scale.db")
	rm := func() {
		for _, suffix := range []string{"", "-wal", "-shm"} {
			_ = os.Remove(path + suffix)
		}
	}
	rm()
	defer rm()
	snap := os.Getenv("SIMPLE_CHANGE_ATTR_SCALE_SNAPSHOT")
	var buildTook, fillTook time.Duration
	if _, err := os.Stat(snap); snap != "" && err == nil {
		copyFile(t, snap, path)
	} else {
		d, err := sqlitestore.Open(ctx, path, sqlitestore.Options{Create: true, CacheSizeKiB: 262144})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
		build := time.Now()
		scalePart(t, d, "111111111111", n)
		fillStart := time.Now()
		if _, err := Update(ctx, d, d, "o", UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		fillTook = time.Since(fillStart)
		scalePart(t, d, "222222222222", nb)
		buildTook = time.Since(build) - fillTook
		if err := d.Checkpoint(ctx); err != nil {
			t.Fatal(err)
		}
		d.Close()
		if snap != "" {
			copyFile(t, path, snap)
		}
	}
	d, err := sqlitestore.Open(ctx, path, sqlitestore.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	res, err := Update(ctx, d, d, "o", UpdateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if ok, why, err := Ready(ctx, d, "o", Config{}); err != nil || !ok {
		t.Fatalf("not ready after the update: %s %v", why, err)
	}
	out := map[string]any{
		"changes_part_a":  n,
		"changes_part_b":  nb,
		"build_s":         buildTook.Seconds(),
		"fill_s":          fillTook.Seconds(),
		"update_mode":     res.Mode,
		"update_written":  res.Attributed,
		"update_new":      res.New,
		"update_reopened": res.ReopenedExisting,
		"update_pending":  res.Pending,
		"update_stored":   res.Stored,
		"update_s":        res.Duration.Seconds(),
		"update_per_s":    float64(res.Attributed) / res.Duration.Seconds(),
		"go":              runtime.Version(),
		"gomaxprocs":      runtime.GOMAXPROCS(0),
		"numcpu":          runtime.NumCPU(),
	}
	b, _ := json.Marshal(out)
	t.Log(string(b))
	if f := os.Getenv("SIMPLE_CHANGE_ATTR_SCALE_OUT"); f != "" {
		fh, err := os.OpenFile(f, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fh.Write(append(b, '\n'))
		_ = fh.Close()
	}
}

// scalePart stores n calls of one account over six hours, one AssumeRole
// session per ten calls, in batches of 5,000 events.
func scalePart(t *testing.T, d *sqlitestore.DB, tenant string, n int) {
	t.Helper()
	span := 6 * time.Hour
	var b []store.EventBatch
	flush := func() {
		if len(b) == 0 {
			return
		}
		if _, err := d.ReplaceEvents(ctx, b); err != nil {
			t.Fatal(err)
		}
		b = b[:0]
	}
	for i := 0; i < n; i++ {
		at := t0.Add(time.Duration(int64(span) * int64(i) / int64(n)))
		key := fmt.Sprintf("ASIAEXAMPLE%s%07d", tenant[:1], i/10)
		role := "arn:aws:iam::" + tenant + ":role/deploy"
		arn := "arn:aws:sts::" + tenant + ":assumed-role/deploy/s-" + key
		if i%10 == 0 {
			s := timeline.Session{Tenant: tenant, EventID: scaleID("s", tenant, i), Kind: timeline.SessionAssumeRole,
				AccessKeyID: key, RoleARN: role, SessionName: "s-" + key, SessionARN: arn, IssuedAt: at, Expires: at.Add(time.Hour),
				Caller: timeline.Actor{Type: "IAMUser", SourceIdentity: carol, AccessKeyID: "AKIAEXAMPLECAROL0001"}}
			b = append(b, store.EventBatch{Key: timeline.EventKey{Org: "o", Source: timeline.SourceCloudTrail, Tenant: tenant, EventID: s.EventID},
				SessionsOnly: true, Sessions: []timeline.Session{s}})
		}
		id := scaleID("e", tenant, i)
		r := timeline.Row{OrgID: "o", Source: timeline.SourceCloudTrail, SourceTenant: tenant, SourceEventID: id,
			Subject: "arn:aws:s3:::bucket-" + id, OccurredAt: at.Add(time.Second), Outcome: timeline.OutcomeSuccess,
			Action: "update", SourceAction: "PutBucketPolicy",
			Actor: timeline.Actor{Type: "AssumedRole", SourceIdentity: arn, IssuerARN: role, AccessKeyID: key, AssertedIdentity: "s-" + key}}
		b = append(b, store.EventBatch{Key: r.EventKey(), Rows: []timeline.Row{r}})
		if len(b) >= 5000 {
			flush()
		}
	}
	flush()
}

// scaleID is a UUID-shaped event id, fixed for (kind, tenant, i).
func scaleID(kind, tenant string, i int) string {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s/%s/%d", kind, tenant, i)))
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o600); err != nil {
		t.Fatal(err)
	}
}
