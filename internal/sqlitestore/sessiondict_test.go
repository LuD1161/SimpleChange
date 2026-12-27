package sqlitestore

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/LuD1161/SimpleChange/internal/store"
	"github.com/LuD1161/SimpleChange/internal/store/storetest"
	"github.com/LuD1161/SimpleChange/internal/timeline"
)

// Event ids and session ARNs at the edges of the encoding rules.
var (
	edgeEventIDs = []string{
		"5c46c069-d64f-44fb-8b7e-efd8bdd6c7fa", // canonical: stored as 16 bytes
		"5C46C069-D64F-44FB-8B7E-EFD8BDD6C7FA", // uppercase: kept as text
		"5c46C069-d64f-44Fb-8b7e-efd8bdd6c7fa", // mixed case: kept as text
		"not-a-uuid",
		"5c46c069d64f44fb8b7eefd8bdd6c7fa",      // no dashes
		"5c46c069-d64f-44fb-8b7e-efd8bdd6c7fa0", // one digit too many
		"5c46c069-d64f-44fb-8b7e-efd8bdd6c7fg",  // not hex
	}
	edgeARNs = []string{
		"arn:aws:sts::111111111111:assumed-role/service-1/c8a0c9e9",
		"arn:aws:sts::111111111111:federated-user/alice",
		"arn:aws:sts::111111111111:assumed-role/service-1/", // ends with a slash
		"arn:aws:iam::111111111111:root",                    // no slash
		"",
		"/",
		"a//b",
	}
)

// The Go encoder and the migration's SQL decide alike: a UUID is stored as
// bytes exactly when it matches the migration's GLOB, and an ARN splits
// where the migration's rtrim splits it.
func TestEncodingMatchesMigration(t *testing.T) {
	d := migrated(t, nil)
	const glob = `'[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-` +
		`[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]-` +
		`[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]'`
	for _, id := range edgeEventIDs {
		var sqlUUID bool
		if err := d.db.QueryRowContext(ctx, `SELECT ? GLOB `+glob, id).Scan(&sqlUUID); err != nil {
			t.Fatal(err)
		}
		if canonicalUUID(id) != sqlUUID {
			t.Errorf("%q: canonicalUUID %v, migration %v", id, canonicalUUID(id), sqlUUID)
		}
	}
	for _, arn := range edgeARNs {
		var prefix string
		if err := d.db.QueryRowContext(ctx, `SELECT CASE WHEN ?1 LIKE '%/%' AND substr(?1, -1) <> '/'
THEN rtrim(?1, replace(?1, '/', '')) ELSE '' END`, arn).Scan(&prefix); err != nil {
			t.Fatal(err)
		}
		p, tail := splitARN(arn)
		if p != prefix || p+tail != arn || (tail == "") != (arn == "") {
			t.Errorf("%q: splitARN (%q, %q), migration prefix %q", arn, p, tail, prefix)
		}
	}
}

// An existing file upgrades in place: the view reads back every value the
// old table held, and writing the same sessions again through the Go
// encoder changes nothing, so old and new rows are encoded alike.
func TestSessionStringsUpgrade(t *testing.T) {
	d, err := Open(ctx, filepath.Join(t.TempDir(), "sc.db"), Options{Create: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	p, err := d.provider()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.UpTo(ctx, 20261227020000); err != nil {
		t.Fatal(err)
	}
	service, _ := json.Marshal(timeline.Actor{Type: "AWSService", SourceIdentity: "ecs-tasks.amazonaws.com"})
	chained, _ := json.Marshal(timeline.Actor{Type: "AssumedRole", AccessKeyID: "ASIAEXAMPLEPARENT001"})
	kinds := []string{timeline.SessionAssumeRole, timeline.SessionWebIdentity, timeline.SessionSAML}
	n := 0
	for i, id := range edgeEventIDs {
		for j, arn := range edgeARNs {
			caller := service
			if (i+j)%2 == 1 {
				caller = chained
			}
			provider := ""
			if kinds[n%3] == timeline.SessionWebIdentity {
				provider = "token.actions.githubusercontent.com"
			}
			if _, err := d.db.ExecContext(ctx, `INSERT INTO sc_sts_sessions (org_id, source_tenant, source_event_id, issued_at,
kind, access_key_id, expires, role_arn, session_name, session_arn, caller, provider, subject)
VALUES ('o', '111111111111', ?, ?, ?, 'ASIAEXAMPLE000000001', ?, 'arn:aws:iam::111111111111:role/service-1', ?, ?, ?, ?, ?)`,
				id, 1_000_000_000+n, kinds[n%3], nullIf(n%4 == 0, 2_000_000_000+n),
				store.SessionNameColumn("c8a0c9e9", arn), arn, string(caller), provider, "sub"); err != nil {
				t.Fatal(err)
			}
			n++
		}
	}
	const cols = `SELECT org_id, source_tenant, source_event_id, issued_at, kind, access_key_id, expires, role_arn,
session_name, session_arn, caller, provider, subject FROM sc_sts_sessions ORDER BY issued_at`
	before := dump(t, d, cols)
	if len(before) != n {
		t.Fatalf("%d rows before, want %d", len(before), n)
	}
	if _, err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if after := dump(t, d, cols); !reflect.DeepEqual(before, after) {
		t.Fatalf("view after upgrade differs:\nbefore %v\nafter  %v", before, after)
	}
	var blobs, inline int
	if err := d.db.QueryRowContext(ctx, `SELECT count(*) FILTER (WHERE typeof(event_id) = 'blob'),
count(*) FILTER (WHERE typeof(caller) = 'text') FROM sc_sessions`).Scan(&blobs, &inline); err != nil {
		t.Fatal(err)
	}
	if blobs != len(edgeARNs) || inline == 0 || inline == n {
		t.Errorf("%d UUIDs as bytes, %d inline callers of %d", blobs, inline, n)
	}
	sessions, err := d.SessionsByKey(ctx, "o", "ASIAEXAMPLE000000001", time.Time{}, storetest.FarFuture)
	if err != nil || len(sessions) != n {
		t.Fatalf("%d sessions read, %v", len(sessions), err)
	}
	for _, s := range sessions {
		if s.SessionARN == "" {
			continue
		}
		got, err := d.SessionsByARN(ctx, "o", s.SessionARN, time.Time{}, storetest.FarFuture)
		if err != nil || len(got) == 0 {
			t.Errorf("SessionsByARN(%q): %d, %v", s.SessionARN, len(got), err)
		}
	}
	key := timeline.EventKey{Org: "o", Source: "aws", Tenant: "111111111111", EventID: "rewrite"}
	if _, err := d.ReplaceEvents(ctx, []store.EventBatch{{Key: key, SessionsOnly: true, Sessions: sessions}}); err != nil {
		t.Fatal(err)
	}
	if g, _ := d.Generation(ctx, "o"); g != 0 {
		t.Errorf("rewriting the upgraded sessions changed them (generation %d)", g)
	}
}

func nullIf(null bool, v int) any {
	if null {
		return nil
	}
	return v
}

func dump(t *testing.T, d *DB, q string) [][]any {
	t.Helper()
	rows, err := d.db.QueryContext(ctx, q)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out [][]any
	for rows.Next() {
		vals := make([]any, 13)
		ptrs := make([]any, len(vals))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		out = append(out, vals)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}
