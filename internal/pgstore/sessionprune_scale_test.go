package pgstore

import (
	"context"
	"encoding/json"
	"os"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
)

// The Postgres side of the session-prune scale harness
// (internal/sqlitestore/sessionprune_scale_test.go has the scenarios). It
// is skipped unless SIMPLE_CHANGE_PRUNE_SCALE_PG is set, with a test
// database (SIMPLE_CHANGE_TEST_DATABASE_URL):
//
//	SIMPLE_CHANGE_PRUNE_SCALE_PG=<sessions per day>[,<changes per day>]
//	SIMPLE_CHANGE_PRUNE_SCALE_OUT=<file the JSON results are appended to> (optional)
//	SIMPLE_CHANGE_PRUNE_SCALE_ONLY=<comma-separated scenario names> (optional)
//	SIMPLE_CHANGE_PRUNE_SCALE_GROWTH=<SessionPruneOptions.Growth> (optional; ignored by a store without it)
//
// The data is synthetic (account 111111111111, invented keys), written with
// bulk SQL in the stored encoding.
func TestPruneScale(t *testing.T) {
	spec := os.Getenv("SIMPLE_CHANGE_PRUNE_SCALE_PG")
	if spec == "" {
		t.Skip("set SIMPLE_CHANGE_PRUNE_SCALE_PG=<sessions per day>[,<changes per day>] to run")
	}
	if testCluster == nil {
		t.Skip("set " + TestDatabaseURLEnv)
	}
	parts := strings.Split(spec, ",")
	perDay, err := strconv.Atoi(parts[0])
	if err != nil || perDay < 1000 {
		t.Fatalf("SIMPLE_CHANGE_PRUNE_SCALE_PG: %q", spec)
	}
	changesPerDay := perDay / 5
	if len(parts) > 1 {
		if changesPerDay, err = strconv.Atoi(parts[1]); err != nil {
			t.Fatalf("SIMPLE_CHANGE_PRUNE_SCALE_PG: %q", spec)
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
	ctx := context.Background()
	T := time.Date(2026, 10, 10, 0, 0, 0, 0, time.UTC)
	for _, sc := range []struct {
		name     string
		from     time.Duration
		keptDays int
		nextHour bool
	}{
		{name: "nothing-expired", from: 24 * time.Hour},
		{name: "steady-1day", from: 26 * time.Hour, nextHour: true},
		{name: "steady-3day", from: 26 * time.Hour, keptDays: 2, nextHour: true},
	} {
		if len(only) > 0 && !only[sc.name] {
			continue
		}
		t.Run(sc.name, func(t *testing.T) {
			db := freshDB(t)
			if _, err := open(t, db.migrateURL, nil).Migrate(ctx, testCluster.runtime); err != nil {
				t.Fatal(err)
			}
			d := open(t, db.runtimeURL, nil)
			g := &pgScaleGen{t: t, d: d, perDay: perDay, changesPerDay: changesPerDay}
			g.setup()
			began := time.Now()
			for k := sc.keptDays; k > 0; k-- {
				end := T.Add(-sc.from - time.Duration(k-1)*24*time.Hour)
				g.add(end.Add(-24*time.Hour), end, true)
			}
			g.add(T.Add(-sc.from), T, false)
			g.analyze()
			var sessions, changes int64
			if err := d.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM sc_sessions), (SELECT count(*) FROM sc_timeline_rows)`).Scan(&sessions, &changes); err != nil {
				t.Fatal(err)
			}
			build := time.Since(began)
			res := map[string]any{"store": "postgres", "scenario": sc.name, "sessions_per_day": perDay, "changes_per_day": changesPerDay,
				"sessions": sessions, "changes": changes, "build_s": build.Seconds(),
				"gomaxprocs": runtime.GOMAXPROCS(0), "num_cpu": runtime.NumCPU(), "go": runtime.Version()}
			t.Logf("%s: built %d sessions, %d changes in %v", sc.name, sessions, changes, build.Round(time.Millisecond))
			prune := func(label string) {
				o := store.SessionPruneOptions{Grace: 24 * time.Hour}
				// Set by name so the harness also builds against a store
				// that has no such option (the "before" numbers).
				if v := reflect.ValueOf(&o).Elem().FieldByName("Growth"); v.IsValid() && growth > 0 {
					v.SetFloat(growth)
					res["growth"] = growth
				}
				t0 := time.Now()
				st, err := d.PruneSessions(ctx, org, o)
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
			prune("first")
			if sc.nextHour {
				g.add(T, T.Add(time.Hour), false)
				g.analyze()
				prune("next_hour")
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
		})
	}
}

type pgScaleGen struct {
	t             *testing.T
	d             *DB
	perDay        int
	changesPerDay int
	next          int64
	nextChange    int64
}

const pgScaleRoles = 300

func (g *pgScaleGen) exec(q string, args ...any) {
	g.t.Helper()
	if _, err := g.d.pool.Exec(context.Background(), q, args...); err != nil {
		g.t.Fatalf("%v\n%s", err, q)
	}
}

// setup adds the strings the sessions reference to the org's dictionary
// and the October 2026 partitions.
func (g *pgScaleGen) setup() {
	g.exec(`SELECT sc_ensure_month('2026-10-01')`)
	g.exec(`INSERT INTO sc_session_strings (org_id, value) VALUES ($1, '111111111111'),
($1, 'arn:aws:iam::111111111111:oidc-provider/token.actions.example.com') ON CONFLICT DO NOTHING`, org)
	g.exec(`INSERT INTO sc_session_strings (org_id, value)
SELECT $1, v FROM (SELECT format('arn:aws:iam::111111111111:role/svc-%s', lpad(k::text, 3, '0')) AS v FROM generate_series(0, $2 - 1) k
  UNION ALL SELECT format('arn:aws:sts::111111111111:assumed-role/svc-%s/', lpad(k::text, 3, '0')) FROM generate_series(0, $2 - 1) k
  UNION ALL SELECT format('{"source_identity": "svc%s.amazonaws.com", "type": "AWSService"}', lpad(k::text, 2, '0')) FROM generate_series(0, 19) k) s
ON CONFLICT DO NOTHING`, org, pgScaleRoles)
}

func (g *pgScaleGen) analyze() {
	g.exec(`ANALYZE sc_sessions`)
	g.exec(`ANALYZE sc_timeline_rows`)
}

// add writes what the SQLite harness's scaleGen.add writes, in the
// Postgres encoding.
func (g *pgScaleGen) add(from, to time.Time, usedOnly bool) {
	g.t.Helper()
	n := int64(float64(g.perDay) * to.Sub(from).Hours() / 24)
	step := to.Sub(from) / time.Duration(n)
	first := g.next
	usedFilter := ""
	if usedOnly {
		usedFilter = "WHERE (" + strconv.FormatInt(first, 10) + " + i) % 50 = 0"
	}
	roles := strconv.Itoa(pgScaleRoles)
	q := `WITH s AS (SELECT $2::bigint + i AS j, $3::timestamptz + i * $4::interval AS at FROM generate_series(0, $5::bigint - 1) i ` + usedFilter + `),
d AS (SELECT value, id FROM sc_session_strings WHERE org_id = $1)
INSERT INTO sc_sessions (org_id, tenant, kind, role, arn_prefix, provider, caller_ref, issued_at, expires, event_key,
    access_key_id, session_name, arn_tail, caller, subject, ingest_seq)
SELECT $1, (SELECT id FROM d WHERE value = '111111111111'),
       CASE WHEN s.j % 50 = 7 THEN -2 ELSE -1 END,
       (SELECT id FROM d WHERE value = format('arn:aws:iam::111111111111:role/svc-%s', lpad((s.j % ` + roles + `)::text, 3, '0'))),
       (SELECT id FROM d WHERE value = format('arn:aws:sts::111111111111:assumed-role/svc-%s/', lpad((s.j % ` + roles + `)::text, 3, '0'))),
       CASE WHEN s.j % 50 = 7 THEN (SELECT id FROM d WHERE value = 'arn:aws:iam::111111111111:oidc-provider/token.actions.example.com') ELSE 0 END,
       CASE WHEN s.j % 5 = 1 THEN 0 ELSE (SELECT id FROM d WHERE value = format('{"source_identity": "svc%s.amazonaws.com", "type": "AWSService"}', lpad((s.j % 20)::text, 2, '0'))) END,
       s.at,
       CASE WHEN s.j % 100 = 3 THEN NULL WHEN s.j % 10 = 4 THEN s.at + interval '12 hours' ELSE s.at + interval '1 hour' END,
       decode(md5(s.j::text), 'hex'),
       format('ASIA%s', lpad(s.j::text, 16, '0')), '',
       CASE WHEN s.j % 2 = 0 THEN format('s-%s', s.j) ELSE format('task-%s', s.j % 997) END,
       CASE WHEN s.j % 5 = 1 THEN jsonb_build_object('access_key_id', format('ASIA%s', lpad((s.j - 1)::text, 16, '0')),
              'source_identity', format('arn:aws:sts::111111111111:assumed-role/svc-%s/', lpad(((s.j - 1) % ` + roles + `)::text, 3, '0')) ||
                 CASE WHEN (s.j - 1) % 2 = 0 THEN format('s-%s', s.j - 1) ELSE format('task-%s', (s.j - 1) % 997) END,
              'type', 'AssumedRole')::text
            ELSE '' END,
       '',
       nextval('sc_ingest_seq')
FROM s`
	g.exec(q, org, first, from, step, n)
	nc := int64(float64(g.changesPerDay) * to.Sub(from).Hours() / 24)
	used := (n + 49) / 50
	if nc > 0 && used > 0 {
		cq := `WITH c AS (SELECT $2::bigint + i AS id, ((($3::bigint + 49) / 50) + (i % $4::bigint)) * 50 AS j FROM generate_series(0, $5::bigint - 1) i)
INSERT INTO sc_timeline_rows (org_id, source, source_tenant, source_event_id, subject, occurred_at, observed_at,
    entity_key, entity_type, action, source_action, actor, facts_hash, ingest_seq)
SELECT $1, 'cloudtrail', '111111111111', format('chg-%s', lpad(c.id::text, 12, '0')),
       format('arn:aws:s3:::bucket-%s', c.id % 5000),
       $6::timestamptz + (c.j - $3::bigint) * $7::interval + interval '5 minutes', $6::timestamptz,
       format('arn:aws:s3:::bucket-%s', c.id % 5000), 'AWS::S3::Bucket', 'update', 'PutBucketTagging',
       jsonb_build_object('source_identity', format('arn:aws:sts::111111111111:assumed-role/svc-%s/', lpad((c.j % ` + roles + `)::text, 3, '0')) ||
                            CASE WHEN c.j % 2 = 0 THEN format('s-%s', c.j) ELSE format('task-%s', c.j % 997) END,
                          'type', 'AssumedRole', 'access_key_id', format('ASIA%s', lpad(c.j::text, 16, '0')),
                          'user_name', format('svc-%s', lpad((c.j % ` + roles + `)::text, 3, '0')),
                          'evidence', jsonb_build_array('userIdentity.arn', 'userIdentity.accessKeyId', 'sessionContext.sessionIssuer.arn')),
       '\x00'::bytea,
       nextval('sc_ingest_seq')
FROM c`
		g.exec(cq, org, g.nextChange, first, used, nc, from, step)
	}
	g.next += n
	g.nextChange += nc
}
