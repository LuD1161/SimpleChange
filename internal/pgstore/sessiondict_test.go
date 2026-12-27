package pgstore

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// The version before 20261227030000_session_strings.sql.
const beforeStrings = int64(20261227020000)

// upgradeSessions are the edge cases of the encoding: event ids that are
// not canonical lowercase UUIDs (one of exactly 16 bytes, the length of a
// UUID's bytes), ARNs with no slash, ending with one, or empty, a chained
// caller next to the service callers it shares nothing with, a kind
// outside the fixed set, and no tenant.
func upgradeSessions() []timeline.Session {
	at := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	svc := timeline.Actor{Type: "AWSService", SourceIdentity: "ec2.amazonaws.com"}
	role := "arn:aws:iam::111111111111:role/app"
	return []timeline.Session{
		{Tenant: acct, EventID: "0b6d4f5e-1c2a-4e3b-9a8f-7d6c5b4a3e2f", Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIAAAAAAAAAAAAAAAA1",
			IssuedAt: at, Expires: at.Add(time.Hour), RoleARN: role, SessionName: "i-0123456789abcdef0",
			SessionARN: "arn:aws:sts::111111111111:assumed-role/app/i-0123456789abcdef0", Caller: svc},
		{Tenant: acct, EventID: "0B6D4F5E-1C2A-4E3B-9A8F-7D6C5B4A3E2F", Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIAAAAAAAAAAAAAAAA2",
			IssuedAt: at.Add(time.Minute), RoleARN: role, SessionName: "upper", SessionARN: "arn:aws:sts::111111111111:assumed-role/app/upper", Caller: svc},
		{Tenant: acct, EventID: "0b6d4f5e-1C2A-4e3b-9A8F-7d6c5b4a3e2f", Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIAAAAAAAAAAAAAAAA3",
			IssuedAt: at.Add(2 * time.Minute), RoleARN: role, SessionName: "mixed", SessionARN: "arn:aws:sts::111111111111:assumed-role/app/mixed", Caller: svc},
		{Tenant: acct, EventID: "not-a-uuid-0001", Kind: timeline.SessionToken, AccessKeyID: "ASIAAAAAAAAAAAAAAAA4",
			IssuedAt: at.Add(3 * time.Minute), Caller: timeline.Actor{Type: "IAMUser", SourceIdentity: "arn:aws:iam::111111111111:user/dev", UserName: "dev"}},
		{Tenant: acct, EventID: "sixteen-bytes-id", Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIAAAAAAAAAAAAAAAA5",
			IssuedAt: at.Add(4 * time.Minute), RoleARN: role, SessionName: "noslash", SessionARN: "arn:aws:sts::111111111111:noslash", Caller: svc},
		{Tenant: acct, EventID: "1b6d4f5e-1c2a-4e3b-9a8f-7d6c5b4a3e2f", Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIAAAAAAAAAAAAAAAA6",
			IssuedAt: at.Add(5 * time.Minute), RoleARN: role, SessionARN: "arn:aws:sts::111111111111:assumed-role/app/", Caller: svc},
		{Tenant: acct, EventID: "2b6d4f5e-1c2a-4e3b-9a8f-7d6c5b4a3e2f", Kind: timeline.SessionAssumeRole, AccessKeyID: "ASIAAAAAAAAAAAAAAAA7",
			IssuedAt: at.Add(6 * time.Minute), RoleARN: "arn:aws:iam::111111111111:role/next", SessionName: "chained",
			SessionARN: "arn:aws:sts::111111111111:assumed-role/next/chained",
			Caller:     timeline.Actor{Type: "AssumedRole", SourceIdentity: "arn:aws:sts::111111111111:assumed-role/app/i-0123456789abcdef0", AccessKeyID: "ASIAAAAAAAAAAAAAAAA1"}},
		{Tenant: acct2, EventID: "3b6d4f5e-1c2a-4e3b-9a8f-7d6c5b4a3e2f", Kind: timeline.SessionWebIdentity, AccessKeyID: "ASIAAAAAAAAAAAAAAAA8",
			IssuedAt: at.Add(8 * time.Minute), RoleARN: "arn:aws:iam::222222222222:role/ci", SessionName: "ci-run",
			SessionARN: "arn:aws:sts::222222222222:assumed-role/ci/ci-run", Provider: "arn:aws:iam::222222222222:oidc-provider/token.actions.example.com",
			Subject: "repo:example/app:ref:refs/heads/main", Caller: timeline.Actor{Type: "WebIdentityUser", SourceIdentity: "repo:example/app"}},
		{Tenant: "", EventID: "4b6d4f5e-1c2a-4e3b-9a8f-7d6c5b4a3e2f", Kind: "custom_kind", AccessKeyID: "ASIAAAAAAAAAAAAAAAA9",
			IssuedAt: at.Add(7 * time.Minute), SessionARN: "", Caller: svc},
	}
}

// putOld writes sessions with the statement of the schema before
// 20261227030000, into the old table.
func putOld(t *testing.T, ctx context.Context, q *DB, org string, ss []timeline.Session) {
	t.Helper()
	for i := range ss {
		s := &ss[i]
		caller, err := json.Marshal(s.Caller)
		if err != nil {
			t.Fatal(err)
		}
		var expires any
		if !s.Expires.IsZero() {
			expires = s.Expires
		}
		if _, err := q.pool.Exec(ctx, `INSERT INTO sc_sts_sessions (org_id, source_tenant, source_event_id, issued_at, kind, access_key_id,
  expires, role_arn, session_name, session_arn, caller, provider, subject) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
			org, s.Tenant, s.EventID, s.IssuedAt, s.Kind, s.AccessKeyID, expires, s.RoleARN,
			store.SessionNameColumn(s.SessionName, s.SessionARN), s.SessionARN, string(caller), s.Provider, s.Subject); err != nil {
			t.Fatal(err)
		}
	}
}

// oldColumns reads an org's sessions as the old table's columns, in text.
func oldColumns(t *testing.T, ctx context.Context, d *DB, org string) []string {
	t.Helper()
	rows, err := d.pool.Query(ctx, `SELECT concat_ws(' | ', source_tenant, source_event_id, issued_at, kind, access_key_id, coalesce(expires::text, 'NULL'),
  role_arn, session_name, session_arn, caller::text, provider, subject)
FROM sc_sts_sessions WHERE org_id = $1 ORDER BY source_event_id COLLATE "C", issued_at`, org)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// encoded reads an org's stored session rows with every dictionary id
// replaced by its string, so rows of two organisations compare.
func encoded(t *testing.T, ctx context.Context, d *DB, org string) []string {
	t.Helper()
	rows, err := d.pool.Query(ctx, `SELECT concat_ws(' | ', coalesce(t.value, '<0>'),
  CASE WHEN s.kind <= 0 THEN s.kind::text ELSE k.value END, coalesce(r.value, '<0>'), coalesce(p.value, '<0>'), coalesce(v.value, '<0>'),
  CASE WHEN s.caller_ref = 0 THEN 'inline' ELSE c.value END, s.issued_at, coalesce(s.expires::text, 'NULL'), encode(s.event_key, 'hex'),
  s.access_key_id, s.session_name, s.arn_tail, s.caller, s.subject)
FROM sc_sessions s
LEFT JOIN sc_session_strings t ON t.org_id = s.org_id AND t.id = s.tenant
LEFT JOIN sc_session_strings k ON k.org_id = s.org_id AND k.id = s.kind
LEFT JOIN sc_session_strings r ON r.org_id = s.org_id AND r.id = s.role
LEFT JOIN sc_session_strings p ON p.org_id = s.org_id AND p.id = s.arn_prefix
LEFT JOIN sc_session_strings v ON v.org_id = s.org_id AND v.id = s.provider
LEFT JOIN sc_session_strings c ON c.org_id = s.org_id AND c.id = s.caller_ref
WHERE s.org_id = $1 ORDER BY s.event_key, s.issued_at`, org)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A database written by the previous schema reads back the same through
// the sc_sts_sessions view after the upgrade, stores its rows exactly as
// the Go writer stores the same sessions, keeps its monthly partitions,
// and a re-delivery of a session it held changes nothing.
func TestSessionStringsUpgrade(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	m := open(t, db.migrateURL, nil)
	p, sdb, err := m.provider(false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sdb.Close() }()
	if _, err := p.UpTo(ctx, beforeStrings); err != nil {
		t.Fatal(err)
	}
	// November gets a partition, as ingest makes one. A session of a
	// month with none lands in the DEFAULT partition; only the old writer
	// stores it, since creating its month now would fail on that row.
	if _, err := m.pool.Exec(ctx, `SELECT sc_ensure_month('2026-11-01')`); err != nil {
		t.Fatal(err)
	}
	ss := upgradeSessions()
	putOld(t, ctx, m, "o-old", ss)
	putOld(t, ctx, m, "o-two", ss[:2]) // a second organisation: its own strings
	stray := ss[3]
	stray.IssuedAt = time.Date(2025, 1, 5, 0, 0, 0, 0, time.UTC)
	putOld(t, ctx, m, "o-def", []timeline.Session{stray})
	before := oldColumns(t, ctx, m, "o-old")
	beforeTwo := oldColumns(t, ctx, m, "o-two")
	beforeDef := oldColumns(t, ctx, m, "o-def")
	if len(before) != len(ss) {
		t.Fatalf("%d old rows", len(before))
	}

	if _, err := m.Migrate(ctx, testCluster.runtime); err != nil {
		t.Fatal(err)
	}
	d := open(t, db.runtimeURL, &Telemetry{})
	if after := oldColumns(t, ctx, d, "o-old"); !slices.Equal(after, before) {
		t.Errorf("view after the upgrade differs:\n got %q\nwant %q", after, before)
	}
	if after := oldColumns(t, ctx, d, "o-two"); !slices.Equal(after, beforeTwo) {
		t.Errorf("second org after the upgrade differs:\n got %q\nwant %q", after, beforeTwo)
	}
	if after := oldColumns(t, ctx, d, "o-def"); !slices.Equal(after, beforeDef) || len(after) != 1 {
		t.Errorf("DEFAULT partition's session after the upgrade differs:\n got %q\nwant %q", after, beforeDef)
	}
	if !tableExists(t, d, "sc_sessions_2026_11") || tableExists(t, d, "sc_sessions_2025_01") || tableExists(t, d, "sc_sts_sessions_2026_11") {
		t.Error("partitions: want sc_sessions_2026_11 only")
	}
	var inDefault int
	if err := m.pool.QueryRow(ctx, `SELECT count(*) FROM sc_sessions_default`).Scan(&inDefault); err != nil || inDefault != 1 {
		t.Errorf("DEFAULT partition holds %d sessions (%v), want 1", inDefault, err)
	}
	// Strings are per organisation and stored once.
	var dup, strs int
	if err := m.pool.QueryRow(ctx, `SELECT count(*) - count(DISTINCT (org_id, value)), count(*) FILTER (WHERE org_id = 'o-old') FROM sc_session_strings`).Scan(&dup, &strs); err != nil {
		t.Fatal(err)
	}
	// o-old: 2 tenants, custom_kind, 3 roles, 3 ARN prefixes (app/,
	// next/, ci/; the other ARNs have none), 1 provider, 3 callers that
	// are not chained (the service, the IAM user, the web identity user).
	if dup != 0 || strs != 2+1+3+3+1+3 {
		t.Errorf("strings: %d duplicates, %d for o-old", dup, strs)
	}

	// The Go writer encodes the same sessions exactly as the migration did.
	for i := range ss {
		if err := d.PutSession(ctx, "o-new", ss[i]); err != nil {
			t.Fatal(err)
		}
	}
	if old, fresh := encoded(t, ctx, d, "o-old"), encoded(t, ctx, d, "o-new"); !slices.Equal(old, fresh) {
		t.Errorf("migration and writer encode differently:\nmigration %q\n   writer %q", old, fresh)
	}
	if fresh := oldColumns(t, ctx, d, "o-new"); !slices.Equal(fresh, before) {
		t.Errorf("writer's rows read back differently:\n got %q\nwant %q", fresh, before)
	}

	// Re-delivering a session stored before the upgrade changes nothing.
	g0, err := d.Generation(ctx, "o-old")
	if err != nil {
		t.Fatal(err)
	}
	for i := range ss {
		if err := d.PutSession(ctx, "o-old", ss[i]); err != nil {
			t.Fatal(err)
		}
	}
	if g1, _ := d.Generation(ctx, "o-old"); g1 != g0 {
		t.Errorf("re-delivery bumped the generation %d -> %d", g0, g1)
	}
	if after := oldColumns(t, ctx, d, "o-old"); !slices.Equal(after, before) {
		t.Errorf("re-delivery changed the rows:\n got %q\nwant %q", after, before)
	}

	// Every read path finds the edge cases.
	for _, s := range ss {
		got, err := d.SessionsByKey(ctx, "o-old", s.AccessKeyID, time.Time{}, s.IssuedAt)
		if err != nil || len(got) != 1 || got[0].EventID != s.EventID || got[0].SessionARN != s.SessionARN {
			t.Errorf("by key %s: %+v %v", s.AccessKeyID, got, err)
		}
		if s.SessionARN == "" {
			continue
		}
		got, err = d.SessionsByARN(ctx, "o-old", s.SessionARN, s.IssuedAt.Add(-time.Hour), s.IssuedAt)
		if err != nil || len(got) != 1 || got[0].EventID != s.EventID {
			t.Errorf("by ARN %s: %+v %v", s.SessionARN, got, err)
		}
	}
	// An ARN whose prefix the dictionary lacks matches no row, not one
	// whose ARN has no prefix and equals the tail.
	if got, err := d.SessionsByARN(ctx, "o-old", "arn:aws:sts::111111111111:other/arn:aws:sts::111111111111:noslash", time.Time{}, time.Now()); err != nil || len(got) != 0 {
		t.Errorf("unknown prefix: %+v %v", got, err)
	}
	if roles, err := d.SessionRoles(ctx, "o-old", timeline.SessionWebIdentity); err != nil || len(roles) != 1 || roles[0].RoleARN != "arn:aws:iam::222222222222:role/ci" {
		t.Errorf("web identity roles: %+v %v", roles, err)
	}
	if roles, err := d.SessionRoles(ctx, "o-old", "custom_kind"); err != nil || len(roles) != 0 {
		t.Errorf("custom kind roles: %+v %v", roles, err)
	}
}

// The Go helpers follow the rules the migration's SQL applies.
func TestEncodingRules(t *testing.T) {
	for id, want := range map[string]string{
		"0b6d4f5e-1c2a-4e3b-9a8f-7d6c5b4a3e2f": "0b6d4f5e1c2a4e3b9a8f7d6c5b4a3e2f",
		"0B6D4F5E-1C2A-4E3B-9A8F-7D6C5B4A3E2F": fmt.Sprintf("%x", "0B6D4F5E-1C2A-4E3B-9A8F-7D6C5B4A3E2F"),
		"sixteen-bytes-id":                     fmt.Sprintf("%x", "sixteen-bytes-id") + "00",
		"":                                     "",
		"0b6d4f5e-1c2a-4e3b-9a8f-7d6c5b4a3e2":  fmt.Sprintf("%x", "0b6d4f5e-1c2a-4e3b-9a8f-7d6c5b4a3e2"),
		"0b6d4f5e+1c2a-4e3b-9a8f-7d6c5b4a3e2f": fmt.Sprintf("%x", "0b6d4f5e+1c2a-4e3b-9a8f-7d6c5b4a3e2f"),
	} {
		if got := fmt.Sprintf("%x", eventKey(id)); got != want {
			t.Errorf("eventKey(%q) = %s, want %s", id, got, want)
		}
	}
	for arn, want := range map[string][2]string{
		"arn:aws:sts::111111111111:assumed-role/app/s": {"arn:aws:sts::111111111111:assumed-role/app/", "s"},
		"arn:aws:sts::111111111111:noslash":            {"", "arn:aws:sts::111111111111:noslash"},
		"arn:aws:sts::111111111111:assumed-role/app/":  {"", "arn:aws:sts::111111111111:assumed-role/app/"},
		"":   {"", ""},
		"/":  {"", "/"},
		"/x": {"/", "x"},
	} {
		if p, tl := splitARN(arn); p != want[0] || tl != want[1] {
			t.Errorf("splitARN(%q) = %q, %q", arn, p, tl)
		}
	}
}

// Writers on separate connections, each with its own cache, storing
// sessions of two organisations that share every string, agree on one id
// per string, lose no session, and read back what they wrote.
func TestSessionStringsConcurrentWriters(t *testing.T) {
	_, db := migrated(t)
	ctx := context.Background()
	const writers, each = 6, 40
	var wg sync.WaitGroup
	errs := make([]error, writers)
	tels := make([]*Telemetry, writers)
	for w := range writers {
		tels[w] = &Telemetry{}
		d := open(t, db.runtimeURL, tels[w])
		wg.Go(func() {
			for i := range each {
				org := []string{"o-a", "o-b"}[i%2]
				s := timeline.Session{Tenant: acct, EventID: fmt.Sprintf("%08x-0000-4000-8000-%012x", w, i), Kind: timeline.SessionAssumeRole,
					AccessKeyID: fmt.Sprintf("ASIA%02d%014d", w, i), IssuedAt: time.Date(2026, 12, 1, 0, w, i, 0, time.UTC),
					RoleARN:    fmt.Sprintf("arn:aws:iam::111111111111:role/r%d", i%5),
					SessionARN: fmt.Sprintf("arn:aws:sts::111111111111:assumed-role/r%d/s-%d-%d", i%5, w, i),
					Caller:     timeline.Actor{Type: "AWSService", SourceIdentity: fmt.Sprintf("svc%d.amazonaws.com", i%3)}}
				if err := d.PutSession(ctx, org, s); err != nil {
					errs[w] = err
					return
				}
			}
		})
	}
	wg.Wait()
	for w, err := range errs {
		if err != nil {
			t.Fatalf("writer %d: %v", w, err)
		}
	}
	d := open(t, db.runtimeURL, nil)
	var sessions, strs, dup int
	if err := d.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM sc_sessions),
  (SELECT count(*) FROM sc_session_strings), (SELECT count(*) - count(DISTINCT (org_id, value)) FROM sc_session_strings)`).Scan(&sessions, &strs, &dup); err != nil {
		t.Fatal(err)
	}
	// Per org: the account, 5 roles, 5 ARN prefixes, 3 callers.
	if sessions != writers*each || strs != 2*(1+5+5+3) || dup != 0 {
		t.Errorf("%d sessions, %d strings, %d duplicates; want %d, %d, 0", sessions, strs, dup, writers*each, 2*(1+5+5+3))
	}
	var added uint64
	for _, tel := range tels {
		added += tel.SessionStringsAdded.Load()
	}
	if added != uint64(strs) {
		t.Errorf("telemetry: %d strings added, want %d", added, strs)
	}
	got, err := d.SessionsByARN(ctx, "o-b", "arn:aws:sts::111111111111:assumed-role/r1/s-3-1", time.Time{}, time.Now())
	if err != nil || len(got) != 1 || got[0].RoleARN != "arn:aws:iam::111111111111:role/r1" || got[0].Caller.SourceIdentity != "svc1.amazonaws.com" {
		t.Errorf("read back: %+v %v", got, err)
	}
}

// Two transactions that add the same string without the organisation's
// lock both end with the id that committed: the second waits on the first
// and reads its row; if the first rolls back, the second adds its own.
func TestResolveStringsRace(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	for _, commit := range []bool{true, false} {
		t.Run(fmt.Sprintf("first commits %v", commit), func(t *testing.T) {
			v := fmt.Sprintf("arn:aws:iam::111111111111:role/race-%v", commit)
			k := dictKey{org: org, value: v}
			tx1, err := d.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx1.Rollback(ctx) }()
			keys1 := map[dictKey]int32{k: 0}
			if n, err := d.resolveStrings(ctx, tx1, keys1); err != nil || n != 1 {
				t.Fatalf("first: %d %v", n, err)
			}
			other := &DB{pool: d.pool, opts: d.opts} // an empty cache, as another process has
			done := make(chan error, 1)
			keys2 := map[dictKey]int32{k: 0}
			var n2 int64
			go func() {
				tx2, err := other.pool.Begin(ctx)
				if err != nil {
					done <- err
					return
				}
				defer func() { _ = tx2.Rollback(ctx) }()
				if n2, err = other.resolveStrings(ctx, tx2, keys2); err != nil {
					done <- err
					return
				}
				done <- tx2.Commit(ctx)
			}()
			// The second blocks on the first's uncommitted row.
			select {
			case err := <-done:
				t.Fatalf("second finished before the first ended: %v", err)
			case <-time.After(300 * time.Millisecond):
			}
			if commit {
				if err := tx1.Commit(ctx); err != nil {
					t.Fatal(err)
				}
			} else if err := tx1.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			var stored int32
			if err := d.pool.QueryRow(ctx, `SELECT id FROM sc_session_strings WHERE org_id = $1 AND value = $2`, org, v).Scan(&stored); err != nil {
				t.Fatal(err)
			}
			if keys2[k] != stored || (commit && (keys1[k] != stored || n2 != 0)) || (!commit && n2 != 1) {
				t.Errorf("first %d, second %d (added %d), stored %d", keys1[k], keys2[k], n2, stored)
			}
		})
	}
}

// A caller is one string whatever JSON spelling it arrives in: the writer
// stores jsonb's text form, as the migration does.
func TestCallerStringIsJSONBText(t *testing.T) {
	d, _ := migrated(t)
	ctx := context.Background()
	s := upgradeSessions()[0]
	if err := d.PutSession(ctx, org, s); err != nil {
		t.Fatal(err)
	}
	var v string
	if err := d.pool.QueryRow(ctx, `SELECT value FROM sc_session_strings WHERE org_id = $1 AND value LIKE '{%'`, org).Scan(&v); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(v, `": "`) { // jsonb's text form puts a space after each colon
		t.Errorf("caller stored as %q, want jsonb's text form", v)
	}
}

// A session written while the upgrade runs is not lost: the migration
// waits for the writer, then copies its row.
func TestSessionStringsUpgradeWaitsForWriters(t *testing.T) {
	db := freshDB(t)
	ctx := context.Background()
	m := open(t, db.migrateURL, nil)
	p, sdb, err := m.provider(false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sdb.Close() }()
	if _, err := p.UpTo(ctx, beforeStrings); err != nil {
		t.Fatal(err)
	}
	ss := upgradeSessions()
	putOld(t, ctx, m, org, ss[:1])
	// A writer of the old schema, mid-transaction.
	tx, err := m.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	caller, _ := json.Marshal(ss[1].Caller)
	if _, err := tx.Exec(ctx, `INSERT INTO sc_sts_sessions (org_id, source_tenant, source_event_id, issued_at, kind, access_key_id, caller)
VALUES ($1, $2, $3, $4, $5, $6, $7)`, org, ss[1].Tenant, ss[1].EventID, ss[1].IssuedAt, ss[1].Kind, ss[1].AccessKeyID, string(caller)); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := open(t, db.migrateURL, nil).Migrate(ctx, "")
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("migration finished while a session write was open: %v", err)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var n int
	if err := m.pool.QueryRow(ctx, `SELECT count(*) FROM sc_sts_sessions WHERE org_id = $1`, org).Scan(&n); err != nil || n != 2 {
		t.Errorf("%d sessions after the upgrade (%v), want 2", n, err)
	}
}
