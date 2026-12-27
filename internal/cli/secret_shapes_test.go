package cli

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/pgstore"
	"github.com/LuD1161/SimpleChange/internal/store"
)

// plantedSecret is the n-th synthetic secret of secretShapeRecords. Each is
// unique, so a hit names the record that leaked it.
func plantedSecret(n int) string { return fmt.Sprintf("plantedS%02dQ7vXk2Lm9", n) }

// secretShapeRecords writes 22 synthetic records holding 23 unique secrets
// where AWS APIs carry them: free text (a command's script, a workflow's
// JSON input), a generic map of environment variables, snake_case key
// names, a tag whose key names a secret, EC2 user data in both of
// ModifyInstanceAttribute's request forms, and the request and response
// fields of secrets, passwords, keys and tokens across services. It
// returns the --in arguments and every record's event id.
func secretShapeRecords(t *testing.T, dir string) ([]string, []string) {
	t.Helper()
	s := plantedSecret
	recs := []struct{ source, name, extra string }{
		{"ssm.amazonaws.com", "SendCommand", `"requestParameters":{"documentName":"AWS-RunShellScript","instanceIds":["i-0example0000001"],"parameters":{"commands":["export TOKEN=` + s(1) + `","./deploy.sh"]}}`},
		{"states.amazonaws.com", "StartExecution", `"requestParameters":{"stateMachineArn":"arn:aws:states:us-east-1:111111111111:stateMachine:example","input":"{\"db\":{\"password\":\"` + s(2) + `\"},\"run\":\"nightly\"}"}`},
		{"amplify.amazonaws.com", "CreateApp", `"requestParameters":{"name":"example-app","environmentVariables":{"API_URL":"https://api.example.com","SERVICE_KEY":"` + s(3) + `"}}`},
		{"cognito-idp.amazonaws.com", "CreateIdentityProvider", `"requestParameters":{"userPoolId":"us-east-1_example","providerName":"ExampleOIDC","providerType":"OIDC","providerDetails":{"client_id":"example-client","client_secret":"` + s(4) + `"}}`},
		{"ec2.amazonaws.com", "CreateTags", `"requestParameters":{"resourcesSet":{"items":[{"resourceId":"i-0example0000001"}]},"tagSet":{"items":[{"key":"db_password","value":"` + s(5) + `"},{"key":"env","value":"prod"}]}}`},
		{"secretsmanager.amazonaws.com", "PutSecretValue", `"requestParameters":{"secretId":"example/db","secretString":"` + s(6) + `","secretBinary":"` + s(7) + `"}`},
		{"iam.amazonaws.com", "CreateLoginProfile", `"requestParameters":{"userName":"example-user","password":"` + s(8) + `","passwordResetRequired":true}`},
		{"iam.amazonaws.com", "CreateAccessKey", `"requestParameters":{"userName":"example-user"},"responseElements":{"accessKey":{"userName":"example-user","accessKeyId":"AKIAEXAMPLEKEY000009","status":"Active","secretAccessKey":"` + s(9) + `"}}`},
		{"rds.amazonaws.com", "CreateDBInstance", `"requestParameters":{"dBInstanceIdentifier":"example-db","masterUsername":"admin","masterUserPassword":"` + s(10) + `"}`},
		{"redshift.amazonaws.com", "CreateCluster", `"requestParameters":{"clusterIdentifier":"example-wh","masterUsername":"admin","masterUserPassword":"` + s(11) + `"}`},
		{"lambda.amazonaws.com", "CreateFunction20150331", `"requestParameters":{"functionName":"example-fn","role":"arn:aws:iam::111111111111:role/example-fn","environment":{"variables":{"DB":"` + s(12) + `"}}},"responseElements":{"functionName":"example-fn","functionArn":"arn:aws:lambda:us-east-1:111111111111:function:example-fn"}`},
		{"ec2.amazonaws.com", "RunInstances", `"requestParameters":{"instanceType":"t3.micro","userData":"` + s(13) + `"},"responseElements":{"instancesSet":{"items":[{"instanceId":"i-0example0000002"}]}}`},
		{"ssm.amazonaws.com", "PutParameter", `"requestParameters":{"name":"example-param","type":"SecureString","value":"` + s(14) + `","overwrite":true}`},
		{"elasticache.amazonaws.com", "CreateReplicationGroup", `"requestParameters":{"replicationGroupId":"example-cache","authToken":"` + s(15) + `"}`},
		{"ecs.amazonaws.com", "RegisterTaskDefinition", `"requestParameters":{"family":"example-task","containerDefinitions":[{"name":"app","image":"example/app:1","environment":[{"name":"DB_URL","value":"` + s(16) + `"}]}]}`},
		{"codebuild.amazonaws.com", "CreateProject", `"requestParameters":{"name":"example-build","environment":{"type":"LINUX_CONTAINER","environmentVariables":[{"name":"BUILD_ARG","value":"` + s(17) + `"}]}}`},
		{"apigateway.amazonaws.com", "CreateApiKey", `"requestParameters":{"name":"example-key","value":"` + s(18) + `","enabled":true}`},
		{"glue.amazonaws.com", "CreateConnection", `"requestParameters":{"connectionInput":{"name":"example-conn","connectionType":"JDBC","connectionProperties":{"USERNAME":"app","PASSWORD":"` + s(19) + `"}}}`},
		{"cloudformation.amazonaws.com", "CreateStack", `"requestParameters":{"stackName":"example-stack","parameters":[{"parameterKey":"DbPassword","parameterValue":"` + s(20) + `"},{"parameterKey":"Env","parameterValue":"prod"}]},"responseElements":{"stackId":"arn:aws:cloudformation:us-east-1:111111111111:stack/example-stack/00000000-0000-4000-8000-000000000020"}`},
		{"amplify.amazonaws.com", "CreateApp", `"requestParameters":{"name":"example-app-2","repository":"https://example.com/repo","accessToken":"` + s(21) + `"}`},
		{"ec2.amazonaws.com", "ModifyInstanceAttribute", `"requestParameters":{"instanceId":"i-0example0000001","attribute":"userData","value":"` + s(22) + `"},"responseElements":{"_return":true}`},
		{"ec2.amazonaws.com", "ModifyInstanceAttribute", `"requestParameters":{"instanceId":"i-0example0000001","userData":{"value":"` + s(23) + `"}},"responseElements":{"_return":true}`},
	}
	var args, ids []string
	for i, r := range recs {
		id := fmt.Sprintf("22222222-0000-0000-0000-%012d", i)
		body := fmt.Sprintf(`{"eventVersion":"1.11","eventID":%q,"eventTime":"2026-10-25T00:00:%02dZ","awsRegion":"us-east-1",`+
			`"recipientAccountId":"111111111111","eventSource":%q,"eventName":%q,"readOnly":false,"eventType":"AwsApiCall","eventCategory":"Management","managementEvent":true,`+
			`"userIdentity":{"type":"AssumedRole","arn":"arn:aws:sts::111111111111:assumed-role/admin/alice@example.com","accountId":"111111111111","accessKeyId":"ASIAEXAMPLEKEY000001"},%s}`,
			id, i, r.source, r.name, r.extra)
		p := filepath.Join(dir, fmt.Sprintf("secret-shape-%d.json", i))
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--in", p)
		ids = append(ids, id)
	}
	return args, ids
}

// plantedSecrets is how many secrets secretShapeRecords plants.
const plantedSecrets = 23

// leaked names the planted secrets text holds.
func leaked(text string) []string {
	var out []string
	for n := 1; n <= plantedSecrets; n++ {
		if strings.Contains(text, plantedSecret(n)) {
			out = append(out, plantedSecret(n))
		}
	}
	return out
}

// None of the 23 secrets reaches any table of the default SQLite store, the
// telemetry, an export, the attribution output, or any way of reading a
// stored record back; the records are still kept, with what is not secret.
func TestSecretShapesNotPersistedSQLite(t *testing.T) {
	for _, raw := range []string{"pointer", "copy"} {
		t.Run(raw, func(t *testing.T) { secretShapesNotPersisted(t, raw) })
	}
}

func secretShapesNotPersisted(t *testing.T, raw string) {
	dir := t.TempDir()
	t.Setenv(pgstore.URLEnv, "")
	in, ids := secretShapeRecords(t, dir)
	state, tel := filepath.Join(dir, "state.jsonl"), filepath.Join(dir, "tel.jsonl")
	export, attr := filepath.Join(dir, "export.jsonl"), filepath.Join(dir, "attr.jsonl")
	var outs []string
	r := sc(t, append([]string{"timeline", "ingest", "--raw", raw, "--state", state, "--telemetry", tel}, in...)...)
	if r.code != 0 {
		t.Fatalf("ingest: %s", r.stderr)
	}
	outs = append(outs, r.stdout, r.stderr)
	for _, args := range [][]string{
		{"timeline", "export", "--state", state, "--telemetry", tel, "--out", export},
		{"timeline", "attribute", "--state", state, "--telemetry", tel, "--out", attr},
	} {
		r := sc(t, args...)
		if r.code != 0 {
			t.Fatalf("%v: %s", args, r.stderr)
		}
		outs = append(outs, r.stdout, r.stderr)
	}
	for _, id := range ids {
		for _, extra := range [][]string{nil, {"--json"}} {
			r := sc(t, append([]string{"timeline", "raw", "--state", state, "--telemetry", "off", "--event", id}, extra...)...)
			if r.code != 0 || !strings.Contains(r.stdout, id) {
				t.Errorf("timeline raw %s: %d %s", id, r.code, r.stderr)
			}
			outs = append(outs, r.stdout, r.stderr)
		}
	}
	for i, o := range outs {
		if l := leaked(o); l != nil {
			t.Errorf("output %d holds %v:\n%s", i, l, o)
		}
	}
	for _, f := range []string{tel, export, attr} {
		b, err := os.ReadFile(f)
		if err != nil || len(b) == 0 {
			t.Fatalf("%s: %v, %d bytes", filepath.Base(f), err, len(b))
		}
		if l := leaked(string(b)); l != nil {
			t.Errorf("%s holds %v", filepath.Base(f), l)
		}
	}

	db, err := sql.Open("sqlite", filepath.Join(dir, "simplechange.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	tables := sqliteTables(t, db)
	if len(tables) < 8 {
		t.Fatalf("tables %v", tables)
	}
	var all strings.Builder
	for _, tb := range tables {
		dumpTable(t, db, tb, &all)
	}
	if l := leaked(all.String()); l != nil {
		t.Errorf("the store holds %v", l)
	}
	var raws int
	if err := db.QueryRow(`SELECT count(*) FROM sc_raw_records`).Scan(&raws); err != nil || raws != len(ids) {
		t.Errorf("raw records: %d, %v; want one per record (%d)", raws, err, len(ids))
	}
	// What is not secret is still there: the other tag, the document name,
	// the client id, the non-secret stack parameter, and the markers.
	for _, want := range []string{`"value":"prod"`, `AWS-RunShellScript`, `example-client`, `"parameterValue":"prod"`, `simplechange_redacted`} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("the store lacks %s", want)
		}
	}
}

func sqliteTables(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`SELECT name FROM sqlite_master WHERE type = 'table'`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		out = append(out, n)
	}
	return out
}

// dumpTable writes every column of every row of tb as text.
func dumpTable(t *testing.T, db *sql.DB, tb string, out *strings.Builder) {
	t.Helper()
	rows, err := db.Query(`SELECT * FROM "` + strings.ReplaceAll(tb, `"`, `""`) + `"`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	vals := make([]sql.RawBytes, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		for i, v := range vals {
			// Compressed records would hide a secret from this search.
			if cols[i] == "record_z" && len(v) > 0 {
				plain, err := store.DecompressRaw(v)
				if err != nil {
					t.Fatal(err)
				}
				v = plain
			}
			out.Write(v)
			out.WriteByte('\n')
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}
