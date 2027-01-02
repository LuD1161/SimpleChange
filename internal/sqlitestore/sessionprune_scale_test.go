package sqlitestore

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/telemetry"
)

// The session-prune scale harness. It builds SQLite files the size of a
// busy account's day (millions of sessions, a million changes) with bulk
// SQL, then times the cleanup an ingest runs at its end. It is skipped
// unless SIMPLE_CHANGE_PRUNE_SCALE is set:
//
//	SIMPLE_CHANGE_PRUNE_SCALE=<sessions per day>[,<changes per day>]
//	SIMPLE_CHANGE_PRUNE_SCALE_DIR=<directory for the files> (default: the test's temp dir)
//	SIMPLE_CHANGE_PRUNE_SCALE_OUT=<file the JSON results are appended to> (optional)
//	SIMPLE_CHANGE_PRUNE_SCALE_ONLY=<comma-separated scenario names> (optional)
//	SIMPLE_CHANGE_PRUNE_SCALE_GROWTH=<SessionPruneOptions.Growth> (optional; ignored by a store without it)
//	SIMPLE_CHANGE_PRUNE_SCALE_USED_EVERY=<n> (optional, default 50: one session in n is used by changes)
//
// Scenarios, all with newest event T:
//
//   - nothing-expired: one day of sessions, [T-24h, T]. With the default
//     24h grace no session expired early enough to be deleted.
//   - steady-1day: the window a database holds after hourly cleanups,
//     sessions issued in [T-26h, T], and one day of changes. The sessions
//     issued in the first hour expired more than the grace before T.
//   - steady-3day: the same window, plus two earlier days of changes and
//     the sessions those changes use (what earlier cleanups kept).
//   - backlog: sessions issued in [T-33h, T] and one earlier day of
//     changes and the sessions they use: a database whose cleanup was put
//     off for nine hours, so about a quarter of its sessions can go.
//
// SIMPLE_CHANGE_PRUNE_SCALE_BUILD_ONLY=1 builds the files without pruning
// them (with SIMPLE_CHANGE_PRUNE_SCALE_KEEP=1, for TestPruneScaleFile).
//
// Each steady scenario then adds the next hour (sessions and changes) and
// runs the cleanup again: what every hourly ingest of a long-lived database
// pays. The data is synthetic (account 111111111111, invented keys).
func TestPruneScale(t *testing.T) {
	spec := os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE")
	if spec == "" {
		t.Skip("set SIMPLE_CHANGE_PRUNE_SCALE=<sessions per day>[,<changes per day>] to run")
	}
	parts := strings.Split(spec, ",")
	perDay, err := strconv.Atoi(parts[0])
	if err != nil || perDay < 1000 {
		t.Fatalf("SIMPLE_CHANGE_PRUNE_SCALE: %q", spec)
	}
	changesPerDay := perDay / 5
	if len(parts) > 1 {
		if changesPerDay, err = strconv.Atoi(parts[1]); err != nil {
			t.Fatalf("SIMPLE_CHANGE_PRUNE_SCALE: %q", spec)
		}
	}
	growth := 0.0
	if v := os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_GROWTH"); v != "" {
		if growth, err = strconv.ParseFloat(v, 64); err != nil {
			t.Fatalf("SIMPLE_CHANGE_PRUNE_SCALE_GROWTH: %q", v)
		}
	}
	only := map[string]bool{}
	for _, s := range strings.Split(os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_ONLY"), ",") {
		if s != "" {
			only[s] = true
		}
	}
	dir := os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_DIR")
	if dir == "" {
		dir = t.TempDir()
	}
	T := time.Date(2026, 10, 10, 0, 0, 0, 0, time.UTC)
	type scenario struct {
		name     string
		from     time.Duration // window start, before T
		keptDays int           // earlier days of changes and the sessions they use
		nextHour bool
	}
	for _, sc := range []scenario{
		{name: "nothing-expired", from: 24 * time.Hour},
		{name: "steady-1day", from: 26 * time.Hour, nextHour: true},
		{name: "steady-3day", from: 26 * time.Hour, keptDays: 2, nextHour: true},
		{name: "backlog", from: 33 * time.Hour, keptDays: 1},
	} {
		if len(only) > 0 && !only[sc.name] {
			continue
		}
		t.Run(sc.name, func(t *testing.T) {
			path := filepath.Join(dir, sc.name+".db")
			for _, suffix := range []string{"", "-wal", "-shm"} {
				_ = os.Remove(path + suffix)
			}
			d, err := Open(ctx, path, Options{Create: true, CacheSizeKiB: 262144})
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				d.Close()
				if os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_KEEP") != "" {
					return
				}
				for _, suffix := range []string{"", "-wal", "-shm"} {
					_ = os.Remove(path + suffix)
				}
			}()
			if _, err := d.Migrate(ctx); err != nil {
				t.Fatal(err)
			}
			g := newScaleGen(t, d, perDay, changesPerDay)
			began := time.Now()
			for k := sc.keptDays; k > 0; k-- {
				end := T.Add(-sc.from - time.Duration(k-1)*24*time.Hour)
				g.add(end.Add(-24*time.Hour), end, true)
			}
			g.add(T.Add(-sc.from), T, false)
			sessions, changes := g.count()
			// The build's WAL goes into the file first, so the first prune
			// does not pay for checkpointing it.
			if err := d.Checkpoint(ctx); err != nil {
				t.Fatal(err)
			}
			build := time.Since(began)
			res := map[string]any{"scenario": sc.name, "sessions_per_day": perDay, "changes_per_day": changesPerDay,
				"sessions": sessions, "changes": changes, "build_s": build.Seconds(),
				"gomaxprocs": runtime.GOMAXPROCS(0), "num_cpu": runtime.NumCPU(), "go": runtime.Version()}
			if fi, err := os.Stat(path); err == nil {
				res["file_bytes"] = fi.Size()
			}
			t.Logf("%s: built %d sessions, %d changes in %v", sc.name, sessions, changes, build.Round(time.Millisecond))
			prune := func(label string) {
				o := store.SessionPruneOptions{Grace: 24 * time.Hour}
				// Growth is set by name so the harness also builds against
				// a store that has no such option (the "before" numbers).
				if v := reflect.ValueOf(&o).Elem().FieldByName("Growth"); v.IsValid() && growth > 0 {
					v.SetFloat(growth)
					res["growth"] = growth
				}
				t0 := time.Now()
				st, err := d.PruneSessions(ctx, "o", o)
				took := time.Since(t0)
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("%s %s: %v %+v", sc.name, label, took.Round(time.Millisecond), st)
				res[label+"_s"] = took.Seconds()
				res[label+"_pruned"] = st.Pruned
				res[label+"_before"] = st.Before
				if v := reflect.ValueOf(st).FieldByName("Timing"); v.IsValid() {
					res[label+"_timing"] = v.Interface()
				}
				if v := reflect.ValueOf(st).FieldByName("Skipped"); v.IsValid() {
					res[label+"_skipped"] = v.Interface()
				}
			}
			if os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_BUILD_ONLY") != "" {
				return
			}
			prune("first")
			if sc.nextHour {
				g.add(T, T.Add(time.Hour), false)
				if err := d.Checkpoint(ctx); err != nil {
					t.Fatal(err)
				}
				prune("next_hour")
			}
			res["peak_rss_bytes"] = telemetry.PeakRSS()
			if out := os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_OUT"); out != "" {
				b, _ := json.Marshal(res)
				f, err := os.OpenFile(out, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				_, _ = f.Write(append(b, '\n'))
				_ = f.Close()
			}
		})
	}
}

// scaleGen writes synthetic sessions and changes with bulk SQL, in the
// stored encoding (sessiondict.go): dictionary ids for the org, account,
// kind, role, ARN prefix, provider and service callers; chained callers
// inline.
type scaleGen struct {
	t             *testing.T
	d             *DB
	perDay        int
	changesPerDay int
	usedEvery     int   // one session in usedEvery is used by changes
	next          int64 // the next session number
	nextChange    int64
}

const scaleRoles = 300

func newScaleGen(t *testing.T, d *DB, perDay, changesPerDay int) *scaleGen {
	g := &scaleGen{t: t, d: d, perDay: perDay, changesPerDay: changesPerDay, usedEvery: 50}
	if v := os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_USED_EVERY"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			t.Fatalf("SIMPLE_CHANGE_PRUNE_SCALE_USED_EVERY: %q", v)
		}
		g.usedEvery = n
	}
	g.exec(`INSERT OR IGNORE INTO sc_session_strings (value) VALUES ('o'), ('111111111111'),
('arn:aws:iam::111111111111:oidc-provider/token.actions.example.com')`)
	g.exec(`CREATE TABLE IF NOT EXISTS temp.scale_role (k INTEGER PRIMARY KEY, role INTEGER, prefix INTEGER)`)
	g.exec(`CREATE TABLE IF NOT EXISTS temp.scale_caller (k INTEGER PRIMARY KEY, id INTEGER)`)
	for k := 0; k < scaleRoles; k++ {
		role := fmt.Sprintf("arn:aws:iam::111111111111:role/svc-%03d", k)
		prefix := fmt.Sprintf("arn:aws:sts::111111111111:assumed-role/svc-%03d/", k)
		g.exec(`INSERT OR IGNORE INTO sc_session_strings (value) VALUES (?), (?)`, role, prefix)
		g.exec(`INSERT INTO temp.scale_role SELECT ?, (SELECT id FROM sc_session_strings WHERE value = ?), (SELECT id FROM sc_session_strings WHERE value = ?)`, k, role, prefix)
	}
	for k := 0; k < 20; k++ {
		c := fmt.Sprintf(`{"source_identity":"svc%02d.amazonaws.com","type":"AWSService"}`, k)
		g.exec(`INSERT OR IGNORE INTO sc_session_strings (value) VALUES (?)`, c)
		g.exec(`INSERT INTO temp.scale_caller SELECT ?, (SELECT id FROM sc_session_strings WHERE value = ?)`, k, c)
	}
	return g
}

func (g *scaleGen) exec(q string, args ...any) {
	g.t.Helper()
	if _, err := g.d.db.ExecContext(ctx, q, args...); err != nil {
		g.t.Fatalf("%v\n%s", err, q)
	}
}

// add writes the sessions issued in [from, to) at perDay a day, and the
// changes that use one in usedEvery of them (fifty by default, ten changes
// each at the default rates), five minutes after the session was issued
// (changesPerDay a day). Of the sessions, one
// in five is chained from the one before it (its caller signs with that
// session's key and names its ARN), one in fifty is a web identity session
// from the OIDC provider, half reuse a session name (so their session ARN
// is shared), one in ten lives 12 hours and one in a hundred has no
// recorded expiry; the rest live one hour. usedOnly writes only the
// sessions the changes use: what earlier cleanups left of an earlier day.
func (g *scaleGen) add(from, to time.Time, usedOnly bool) {
	g.t.Helper()
	n := int64(float64(g.perDay) * to.Sub(from).Hours() / 24)
	step := to.Sub(from).Nanoseconds() / n
	first := g.next
	usedFilter := ""
	if usedOnly {
		usedFilter = "WHERE (first + i) % " + strconv.Itoa(g.usedEvery) + " = 0"
	}
	tx, err := g.d.db.BeginTx(ctx, nil)
	if err != nil {
		g.t.Fatal(err)
	}
	q := `WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < ? - 1),
p AS (SELECT ? AS first, ? AS t0, ? AS step),
s AS (SELECT first + i AS j, t0 + i * step AS at FROM n, p ` + usedFilter + `)
INSERT INTO sc_sessions (org, tenant, event_id, issued_at, kind, access_key_id, expires, role, session_name,
    arn_prefix, arn_tail, caller, provider, subject, ingest_seq)
SELECT (SELECT id FROM sc_session_strings WHERE value = 'o'),
       (SELECT id FROM sc_session_strings WHERE value = '111111111111'),
       randomblob(16), s.at,
       CASE WHEN s.j % 50 = 7 THEN 3 ELSE 2 END,
       printf('ASIA%016d', s.j),
       CASE WHEN s.j % 100 = 3 THEN NULL WHEN s.j % 10 = 4 THEN s.at + 43200000000000 ELSE s.at + 3600000000000 END,
       r.role, '', r.prefix,
       CASE WHEN s.j % 2 = 0 THEN printf('s-%d', s.j) ELSE printf('task-%d', s.j % 997) END,
       CASE WHEN s.j % 5 = 1 THEN json_object('access_key_id', printf('ASIA%016d', s.j - 1),
              'source_identity', printf('arn:aws:sts::111111111111:assumed-role/svc-%03d/', (s.j - 1) % ` + strconv.Itoa(scaleRoles) + `) ||
                 CASE WHEN (s.j - 1) % 2 = 0 THEN printf('s-%d', s.j - 1) ELSE printf('task-%d', (s.j - 1) % 997) END,
              'type', 'AssumedRole')
            ELSE (SELECT id FROM temp.scale_caller WHERE k = s.j % 20) END,
       CASE WHEN s.j % 50 = 7 THEN (SELECT id FROM sc_session_strings WHERE value = 'arn:aws:iam::111111111111:oidc-provider/token.actions.example.com') ELSE 1 END,
       '', (SELECT top + 1 FROM sc_ingest_seq WHERE id = 1)
FROM s JOIN temp.scale_role r ON r.k = s.j % ` + strconv.Itoa(scaleRoles)
	if _, err := tx.ExecContext(ctx, q, n, first, from.UnixNano(), step); err != nil {
		_ = tx.Rollback()
		g.t.Fatalf("%v\n%s", err, q)
	}
	// Changes: spread over the used sessions (j % usedEvery == 0), so
	// changesPerDay a day.
	u, u1 := strconv.Itoa(g.usedEvery), strconv.Itoa(g.usedEvery-1)
	nc := int64(float64(g.changesPerDay) * to.Sub(from).Hours() / 24)
	cq := `WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i < ? - 1),
p AS (SELECT ? AS first, ? AS t0, ? AS step, ? AS used, ? AS c0),
c AS (SELECT c0 + i AS id, ((first + ` + u1 + `) / ` + u + ` + (i % used)) * ` + u + ` AS j FROM n, p)
INSERT INTO sc_timeline_rows (org_id, source, source_tenant, source_event_id, subject, occurred_at, observed_at,
    entity_key, entity_type, action, source_action, actor, facts_hash, ingest_seq)
SELECT 'o', 'cloudtrail', '111111111111', printf('chg-%012d', c.id),
       printf('arn:aws:s3:::bucket-%d', c.id % 5000),
       p.t0 + (c.j - p.first) * p.step + 300000000000, p.t0,
       printf('arn:aws:s3:::bucket-%d', c.id % 5000), 'AWS::S3::Bucket', 'update', 'PutBucketTagging',
       json_object('source_identity', printf('arn:aws:sts::111111111111:assumed-role/svc-%03d/', c.j % ` + strconv.Itoa(scaleRoles) + `) ||
                     CASE WHEN c.j % 2 = 0 THEN printf('s-%d', c.j) ELSE printf('task-%d', c.j % 997) END,
                   'type', 'AssumedRole', 'access_key_id', printf('ASIA%016d', c.j),
                   'user_name', printf('svc-%03d', c.j % ` + strconv.Itoa(scaleRoles) + `),
                   'evidence', json_array('userIdentity.arn', 'userIdentity.accessKeyId', 'sessionContext.sessionIssuer.arn')),
       x'00', (SELECT top + 1 FROM sc_ingest_seq WHERE id = 1)
FROM c, p`
	used := (n + int64(g.usedEvery) - 1) / int64(g.usedEvery)
	if nc > 0 && used > 0 {
		if _, err := tx.ExecContext(ctx, cq, nc, first, from.UnixNano(), step, used, g.nextChange); err != nil {
			_ = tx.Rollback()
			g.t.Fatalf("%v\n%s", err, cq)
		}
	}
	// Each batch takes the next ingest sequence number, as a store write
	// does (the insert triggers require top + 1).
	if _, err := tx.ExecContext(ctx, `UPDATE sc_ingest_seq SET top = top + 1 WHERE id = 1`); err != nil {
		_ = tx.Rollback()
		g.t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		g.t.Fatal(err)
	}
	g.next += n
	g.nextChange += nc
}

func (g *scaleGen) count() (sessions, changes int64) {
	g.t.Helper()
	if err := g.d.db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sc_sessions), (SELECT count(*) FROM sc_timeline_rows)`).Scan(&sessions, &changes); err != nil {
		g.t.Fatal(err)
	}
	return sessions, changes
}
