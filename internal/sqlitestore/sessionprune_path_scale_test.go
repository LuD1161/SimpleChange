package sqlitestore

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestPrunePathBuild builds a SQLite file for the session prune path
// harness: a store whose full pass keeps a chosen number of sessions and
// removes a chosen number, so the batched delete and the copy-and-swap can
// be timed on the same input (TestPruneScaleFile with
// SIMPLE_CHANGE_PRUNE_SCALE_PATH set, on a copy of the file). It is skipped
// unless SIMPLE_CHANGE_PRUNE_PATH_BUILD is set:
//
//	SIMPLE_CHANGE_PRUNE_PATH_BUILD=<retained>,<removed>[,<other org's sessions>]
//	SIMPLE_CHANGE_PRUNE_PATH_FILE=<database file to write>
//
// The retained sessions are recent (issued in the last day before the
// newest event T), and one in fifty of them is used by stored changes. The
// removed sessions were issued between T-84h and T-60h, so they expired
// more than the 24h grace before T whatever their lifetime, and no change
// uses them; a few the planner still keeps (the first chained from a
// removed session, role markers) are reported in the prune's stats. The
// other org's sessions are copies of the retained ones under a second org:
// the swap copies them too, the delete never reads them. The data is
// synthetic (account 111111111111, invented keys).
func TestPrunePathBuild(t *testing.T) {
	spec := os.Getenv("SIMPLE_CHANGE_PRUNE_PATH_BUILD")
	if spec == "" {
		t.Skip("set SIMPLE_CHANGE_PRUNE_PATH_BUILD=<retained>,<removed>[,<other org's sessions>] to run")
	}
	path := os.Getenv("SIMPLE_CHANGE_PRUNE_PATH_FILE")
	if path == "" {
		t.Fatal("SIMPLE_CHANGE_PRUNE_PATH_FILE is not set")
	}
	var n [3]int
	for i, p := range strings.Split(spec, ",") {
		v, err := strconv.Atoi(p)
		if i > 2 || err != nil || v < 0 {
			t.Fatalf("SIMPLE_CHANGE_PRUNE_PATH_BUILD: %q", spec)
		}
		n[i] = v
	}
	retained, removed, other := n[0], n[1], n[2]
	if retained < 1 || removed < 1 {
		t.Fatalf("SIMPLE_CHANGE_PRUNE_PATH_BUILD: %q: retained and removed must be positive", spec)
	}
	for _, suffix := range []string{"", "-wal", "-shm"} {
		_ = os.Remove(path + suffix)
	}
	d, err := Open(ctx, path, Options{Create: true, CacheSizeKiB: 262144})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	T := time.Date(2026, 10, 10, 0, 0, 0, 0, time.UTC)
	began := time.Now()
	// Removed: one day of sessions at removed a day, no changes.
	g := newScaleGen(t, d, removed, 0)
	g.add(T.Add(-84*time.Hour), T.Add(-60*time.Hour), false)
	// Retained: one day at retained a day, with their changes.
	g.perDay, g.changesPerDay = retained, max(retained/5, 1)
	g.add(T.Add(-24*time.Hour), T, false)
	if other > 0 {
		g.exec(`INSERT OR IGNORE INTO sc_session_strings (value) VALUES ('other-org')`)
		o := (retained + 1) / 2 // rows copied per pass, from the recent ones
		for done := 0; done < other; done += o {
			g.exec(`INSERT INTO sc_sessions (org, tenant, event_id, issued_at, kind, access_key_id, expires, role, session_name,
    arn_prefix, arn_tail, caller, provider, subject, ingest_seq)
SELECT (SELECT id FROM sc_session_strings WHERE value = 'other-org'), tenant, randomblob(16), issued_at, kind,
    access_key_id, expires, role, session_name, arn_prefix, arn_tail, caller, provider, subject,
    (SELECT top + 1 FROM sc_ingest_seq WHERE id = 1)
FROM sc_sessions WHERE org = (SELECT id FROM sc_session_strings WHERE value = 'o') AND issued_at >= ?
ORDER BY rowid LIMIT ?`, T.Add(-24*time.Hour).UnixNano(), min(o, other-done))
			g.exec(`UPDATE sc_ingest_seq SET top = top + 1 WHERE id = 1`)
		}
	}
	if err := d.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	sessions, changes := g.count()
	var fileBytes int64
	if fi, err := os.Stat(path); err == nil {
		fileBytes = fi.Size()
	}
	t.Logf("built %s: %d sessions (retained %d, removed %d, other org %d), %d changes, %d bytes, in %v",
		path, sessions, retained, removed, other, changes, fileBytes, time.Since(began).Round(time.Millisecond))
}
