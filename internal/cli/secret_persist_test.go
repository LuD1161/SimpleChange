package cli

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/server"
	"github.com/LuD1161/SimpleChange/internal/sqlitestore"
	"github.com/LuD1161/SimpleChange/internal/store"
)

// secretMark is in every synthetic secret below; no stored byte may hold it.
const secretMark = "hunter2-not-a-real-secret"

// secretRecordFiles writes synthetic records that carry secret values where
// AWS logs them (normally masked) and where a careless rule could pick them
// up: PutSecretValue's secretString and secretBinary, RDS's
// masterUserPassword in the request and nested in the response, a secret
// inside an object value a rule reads whole, and a call with no rule (kept
// as a no-rule row) whose request holds one. The rest put secrets where the
// stored raw record (ADR-0016) would carry them: at the record's top level,
// deep in a request, in a response's new access key, in a stack
// parameter's name/value pair, in Lambda environment variables, in a value
// only a rule marks secret, and, for a call with no rule, under names that
// merely contain a secret word.
//
// It returns the --in arguments and the event id of every record.
func secretRecordFiles(t *testing.T, dir string) ([]string, []string) {
	t.Helper()
	recs := []struct{ source, name, extra string }{
		{"secretsmanager.amazonaws.com", "PutSecretValue", `"requestParameters":{"secretId":"prod/db","secretString":"` + secretMark + `-1","secretBinary":"` + secretMark + `-2"}`},
		{"rds.amazonaws.com", "CreateDBInstance", `"requestParameters":{"dBInstanceIdentifier":"prod-db","masterUserPassword":"` + secretMark + `-3"},"responseElements":{"pendingModifiedValues":{"masterUserPassword":"` + secretMark + `-4"}}`},
		{"rds.amazonaws.com", "ModifyDBInstance", `"requestParameters":{"dBInstanceIdentifier":"prod-db","masterUserPassword":"` + secretMark + `-5"},"responseElements":{"pendingModifiedValues":{"masterUserPassword":"` + secretMark + `-6"}}`},
		{"ec2.amazonaws.com", "ModifyNetworkInterfaceAttribute", `"requestParameters":{"networkInterfaceId":"eni-0example0000001","attachment":{"attachmentId":"eni-attach-1","extra":{"password":"` + secretMark + `-7"}}}`},
		{"rds.amazonaws.com", "ModifyDBCluster", `"requestParameters":{"dBClusterIdentifier":"prod","masterUserPassword":"` + secretMark + `-8"},"resources":[{"ARN":"arn:aws:rds:us-east-1:111111111111:cluster:prod"}]`},
		{"iam.amazonaws.com", "CreateAccessKey", `"password":"` + secretMark + `-9","requestParameters":{"userName":"example-user"},"responseElements":{"accessKey":{"userName":"example-user","accessKeyId":"AKIAEXAMPLEKEY000009","status":"Active","secretAccessKey":"` + secretMark + `-10"}}`},
		{"cloudformation.amazonaws.com", "CreateStack", `"requestParameters":{"stackName":"example-stack","templateURL":"https://example.com/t.json","parameters":[{"parameterKey":"DbPassword","parameterValue":"` + secretMark + `-11"},{"parameterKey":"Env","parameterValue":"prod"}]},"responseElements":{"stackId":"arn:aws:cloudformation:us-east-1:111111111111:stack/example-stack/00000000-0000-4000-8000-000000000011"}`},
		{"lambda.amazonaws.com", "CreateFunction20150331", `"requestParameters":{"functionName":"example-fn","runtime":"python3.12","role":"arn:aws:iam::111111111111:role/example-fn","environment":{"variables":{"DB_URL":"postgres://u:` + secretMark + `-12@db.example.com/x"}}},"responseElements":{"functionName":"example-fn","functionArn":"arn:aws:lambda:us-east-1:111111111111:function:example-fn"}`},
		{"ssm.amazonaws.com", "PutParameter", `"requestParameters":{"name":"example-param","type":"SecureString","value":"` + secretMark + `-13","overwrite":true}`},
		{"example-service.amazonaws.com", "UpdateWidgetConfig", `"requestParameters":{"widgetId":"w-1","dbPassword":"` + secretMark + `-14","settings":{"auth":{"clientSecret":"` + secretMark + `-15","apiKeyValue":"` + secretMark + `-16"}},"options":[{"name":"adminPassword","value":"` + secretMark + `-17"}]}`},
	}
	var args, ids []string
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
		ids = append(ids, fmt.Sprintf("11111111-0000-0000-0000-%012d", i))
	}
	return args, ids
}

// rawOutputs reads every record's stored copy back the ways a reader can:
// timeline raw (text and --json), the raw API and the raw page, for org
// "local" of st. It fails unless each event has a copy, read from the
// file it came from.
func rawOutputs(t *testing.T, st store.Store, ids []string, stateArgs ...string) []string {
	t.Helper()
	var outs []string
	srv, err := server.New(server.Options{Source: server.Static{Store: st}, Rules: rules.MustDefault(), Auth: server.SingleOrg("local"), Now: time.Now})
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		// The database stores compress records, so a search of their bytes
		// finds nothing: look at what they decompress to.
		recs, err := st.RawRecords(t.Context(), "local", id)
		if err != nil || len(recs) != 1 {
			t.Fatalf("%s: %d records %v", id, len(recs), err)
		}
		outs = append(outs, string(recs[0].Record))
		for _, extra := range [][]string{nil, {"--json"}} {
			args := append(append([]string{"timeline", "raw", "--telemetry", "off", "--event", id}, stateArgs...), extra...)
			r := sc(t, args...)
			if r.code != 0 || !strings.Contains(r.stdout, id) || !strings.Contains(r.stdout, "secret-") {
				t.Errorf("timeline raw %s %v: %d %s %s", id, extra, r.code, r.stdout, r.stderr)
			}
			outs = append(outs, r.stdout, r.stderr)
		}
		for _, target := range []string{"/sec/change/events/" + id + "/raw", "/classic/events/" + id + "/raw"} {
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), id) {
				t.Errorf("%s: %d %s", target, rec.Code, rec.Body.String())
			}
			outs = append(outs, rec.Body.String())
		}
	}
	return outs
}

// noSecretInOutputs fails when any output holds the secret mark, and
// unless the redactions show (a hint, a marker).
func noSecretInOutputs(t *testing.T, outs []string) {
	t.Helper()
	all := strings.Join(outs, "\n")
	if strings.Contains(all, secretMark) {
		for i, o := range outs {
			if strings.Contains(o, secretMark) {
				t.Errorf("output %d holds a synthetic secret:\n%s", i, o)
			}
		}
	}
	for _, want := range []string{`"fp":"fp:`, `simplechange_redacted`, `"parameterValue":"prod"`, `secretAccessKey`} {
		if !strings.Contains(all, want) {
			t.Errorf("no output shows %s", want)
		}
	}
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

// The store keeps rows and a redacted copy of each record (ADR-0016) with
// where it was read (raw_ref, file and line): a secret the record carries
// reaches neither the JSONL state, nor telemetry, nor an export, nor any
// way of reading the copy back (CLI, API, page).
func TestSecretsNotPersistedJSONL(t *testing.T) {
	for _, raw := range []string{"pointer", "copy"} {
		t.Run(raw, func(t *testing.T) { secretsNotPersistedJSONL(t, raw) })
	}
}

func secretsNotPersistedJSONL(t *testing.T, raw string) {
	dir := t.TempDir()
	in, ids := secretRecordFiles(t, dir)
	state, tel, out := filepath.Join(dir, "state.jsonl"), filepath.Join(dir, "tel.jsonl"), filepath.Join(dir, "pred.jsonl")
	t.Setenv(pgstore.URLEnv, "")
	if r := sc(t, append([]string{"timeline", "ingest", "--raw", raw, "--db", "jsonl", "--state", state, "--telemetry", tel}, in...)...); r.code != 0 || strings.Contains(r.stderr+r.stdout, secretMark) {
		t.Fatalf("ingest: %d %s", r.code, r.stderr)
	}
	if r := sc(t, "timeline", "export", "--db", "jsonl", "--state", state, "--telemetry", "off", "--out", out); r.code != 0 {
		t.Fatal(r.stderr)
	}
	if b, _ := os.ReadFile(state); strings.Count(string(b), `"source_action"`) < len(ids) || strings.Count(string(b), `"kind":"raw"`) != len(ids) {
		t.Fatalf("expected a row and a raw record for every record, state:\n%s", b)
	}
	noSecretIn(t, state, tel, out)
	m, err := loadState(state)
	if err != nil {
		t.Fatal(err)
	}
	noSecretInOutputs(t, rawOutputs(t, m, ids, "--db", "jsonl", "--state", state))
}

// The same on Postgres: no column of any table holds the secret, and no
// way of reading a stored record back shows one.
func TestSecretsNotPersistedPostgres(t *testing.T) {
	for _, raw := range []string{"pointer", "copy"} {
		t.Run(raw, func(t *testing.T) { secretsNotPersistedPostgres(t, raw) })
	}
}

func secretsNotPersistedPostgres(t *testing.T, raw string) {
	u := migratedDB(t)
	dir := t.TempDir()
	in, ids := secretRecordFiles(t, dir)
	if r := sc(t, append([]string{"timeline", "ingest", "--raw", raw, "--state", filepath.Join(dir, "s.jsonl"), "--telemetry", "off"}, in...)...); r.code != 0 {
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
	var raws int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM sc_raw_records`).Scan(&raws); err != nil || raws != len(ids) {
		t.Errorf("%d raw records, want %d (%v)", raws, len(ids), err)
	}
	d, err := pgstore.Open(ctx, u, pgstore.Options{})
	if err != nil {
		t.Fatal(pgstore.RedactURL(err.Error()))
	}
	defer d.Close()
	noSecretInOutputs(t, rawOutputs(t, d, ids))
}

// The same on the default SQLite store.
func TestSecretsNotPersistedSQLite(t *testing.T) {
	t.Setenv(pgstore.URLEnv, "")
	for _, raw := range []string{"pointer", "copy"} {
		t.Run(raw, func(t *testing.T) {
			dir := t.TempDir()
			in, ids := secretRecordFiles(t, dir)
			state := filepath.Join(dir, "state", "timeline.jsonl")
			if r := sc(t, append([]string{"timeline", "ingest", "--raw", raw, "--state", state, "--telemetry", "off"}, in...)...); r.code != 0 {
				t.Fatalf("ingest: %s", r.stderr)
			}
			file := filepath.Join(filepath.Dir(state), DefaultDBFile)
			noSecretIn(t, file)
			d, err := sqlitestore.Open(t.Context(), file, sqlitestore.Options{})
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			noSecretInOutputs(t, rawOutputs(t, d, ids, "--state", state))
		})
	}
}
