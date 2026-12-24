package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
)

// secretMark is in every synthetic secret below; no stored byte may hold it.
const secretMark = "hunter2-not-a-real-secret"

// secretRecords writes synthetic records that carry secret values where
// AWS logs them (normally masked) and where a careless rule could pick them
// up: PutSecretValue's secretString and secretBinary, RDS's
// masterUserPassword in the request and nested in the response, a secret
// inside an object value a rule reads whole, and a call with no rule (kept
// as a no-rule row) whose request holds one.
func secretRecords(t *testing.T, dir string) []string {
	t.Helper()
	recs := []struct{ source, name, extra string }{
		{"secretsmanager.amazonaws.com", "PutSecretValue", `"requestParameters":{"secretId":"prod/db","secretString":"` + secretMark + `-1","secretBinary":"` + secretMark + `-2"}`},
		{"rds.amazonaws.com", "CreateDBInstance", `"requestParameters":{"dBInstanceIdentifier":"prod-db","masterUserPassword":"` + secretMark + `-3"},"responseElements":{"pendingModifiedValues":{"masterUserPassword":"` + secretMark + `-4"}}`},
		{"rds.amazonaws.com", "ModifyDBInstance", `"requestParameters":{"dBInstanceIdentifier":"prod-db","masterUserPassword":"` + secretMark + `-5"},"responseElements":{"pendingModifiedValues":{"masterUserPassword":"` + secretMark + `-6"}}`},
		{"ec2.amazonaws.com", "ModifyNetworkInterfaceAttribute", `"requestParameters":{"networkInterfaceId":"eni-0example0000001","attachment":{"attachmentId":"eni-attach-1","extra":{"password":"` + secretMark + `-7"}}}`},
		{"rds.amazonaws.com", "ModifyDBCluster", `"requestParameters":{"dBClusterIdentifier":"prod","masterUserPassword":"` + secretMark + `-8"},"resources":[{"ARN":"arn:aws:rds:us-east-1:111111111111:cluster:prod"}]`},
	}
	var args []string
	for i, r := range recs {
		body := fmt.Sprintf(`{"eventVersion":"1.11","eventID":"11111111-0000-0000-0000-%012d","eventTime":"2026-10-25T00:00:%02dZ","awsRegion":"us-east-1",`+
			`"recipientAccountId":"111111111111","eventSource":%q,"eventName":%q,"readOnly":false,"eventType":"AwsApiCall","eventCategory":"Management","managementEvent":true,`+
			`"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/admin/alice@example.com","accountId":"111111111111","accessKeyId":"ASIAEXAMPLEKEY000001"},%s}`,
			i, i, r.source, r.name, r.extra)
		p := filepath.Join(dir, fmt.Sprintf("secret-%d.json", i))
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--in", p)
	}
	return args
}

// noSecret fails when any file under dir holds the secret mark.
func noSecretIn(t *testing.T, files ...string) {
	t.Helper()
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if len(b) == 0 {
			t.Errorf("%s is empty", filepath.Base(f))
		}
		if strings.Contains(string(b), secretMark) {
			t.Errorf("%s holds a synthetic secret", filepath.Base(f))
		}
	}
}

// The store keeps rows and a pointer to the raw record (raw_ref, file and
// line), never the raw record: a secret the record carries reaches neither
// the JSONL state, nor telemetry, nor an export.
func TestSecretsNotPersistedJSONL(t *testing.T) {
	dir := t.TempDir()
	in := secretRecords(t, dir)
	state, tel, out := filepath.Join(dir, "state.jsonl"), filepath.Join(dir, "tel.jsonl"), filepath.Join(dir, "pred.jsonl")
	t.Setenv(pgstore.URLEnv, "")
	if r := sc(t, append([]string{"timeline", "ingest", "--state", state, "--telemetry", tel}, in...)...); r.code != 0 || strings.Contains(r.stderr+r.stdout, secretMark) {
		t.Fatalf("ingest: %d %s", r.code, r.stderr)
	}
	if r := sc(t, "timeline", "export", "--state", state, "--telemetry", "off", "--out", out); r.code != 0 {
		t.Fatal(r.stderr)
	}
	if b, _ := os.ReadFile(state); strings.Count(string(b), `"source_action"`) < 5 {
		t.Fatalf("expected a row for every record, state:\n%s", b)
	}
	noSecretIn(t, state, tel, out)
}

// The same on Postgres: no column of any table holds the secret.
func TestSecretsNotPersistedPostgres(t *testing.T) {
	u := migratedDB(t)
	dir := t.TempDir()
	in := secretRecords(t, dir)
	if r := sc(t, append([]string{"timeline", "ingest", "--state", filepath.Join(dir, "s.jsonl"), "--telemetry", "off"}, in...)...); r.code != 0 {
		t.Fatalf("ingest: %s", r.stderr)
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, u)
	if err != nil {
		t.Fatal(pgstore.RedactURL(err.Error()))
	}
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, `SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, n)
	}
	rows.Close()
	if len(tables) == 0 {
		t.Fatal("no tables")
	}
	stored := 0
	for _, tb := range tables {
		var hits, n int
		q := fmt.Sprintf(`SELECT count(*) FILTER (WHERE t::text LIKE '%%' || $1 || '%%'), count(*) FROM %s t`, pgx.Identifier{tb}.Sanitize())
		if err := conn.QueryRow(ctx, q, secretMark).Scan(&hits, &n); err != nil {
			t.Fatal(err)
		}
		stored += n
		if hits > 0 {
			t.Errorf("table %s: %d rows hold a synthetic secret", tb, hits)
		}
	}
	if stored == 0 {
		t.Error("nothing was stored")
	}
}
