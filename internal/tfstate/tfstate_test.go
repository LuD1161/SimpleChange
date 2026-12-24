package tfstate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/LuD1161/SimpleChange/internal/attrib"
	"github.com/LuD1161/SimpleChange/internal/awsenvtest"
)

const (
	seState      = "testdata/simple-events-111111111111.tfstate"
	modulesState = "testdata/modules.tfstate"
	planted      = "PLANTED-SECRET"
)

func load(t *testing.T, tel *Telemetry, sources ...Source) *Index {
	t.Helper()
	x, err := Load(context.Background(), sources, Options{Tel: tel})
	if err != nil {
		t.Fatal(err)
	}
	return x
}

type lookupCase struct {
	account, arn string
	want         attrib.Managed
}

func check(t *testing.T, x *Index, cases []lookupCase) {
	t.Helper()
	for _, c := range cases {
		if got := x.Lookup(c.account, c.arn); got != c.want {
			t.Errorf("Lookup(%q, %q) = %+v, want %+v", c.account, c.arn, got, c.want)
		}
	}
}

func inCode(addr string) attrib.Managed {
	return attrib.Managed{Known: true, InCode: true, Address: addr}
}

var notInCode = attrib.Managed{Known: true}

// The state SimpleEvents writes for its fictional company: lookups by ARN
// return the address, and coverage follows the state's accounts.
func TestSimpleEventsState(t *testing.T) {
	tel := &Telemetry{}
	x := load(t, tel, Source{Source: seState})
	st := x.States()
	if len(st) != 1 || st[0].Serial != 1 || st[0].Lineage != "00000000-0000-4000-8000-111111111111" ||
		strings.Join(st[0].Accounts, ",") != "111111111111" || !st[0].AccountsDerived || st[0].Instances != 15 {
		t.Fatalf("states = %+v", st)
	}
	check(t, x, []lookupCase{
		{"111111111111", "arn:aws:s3:::example-prod-assets", inCode("aws_s3_bucket.assets")},
		// A bucket ARN carries no account: the change's account decides coverage.
		{"111111111111", "arn:aws:s3:::example-prod-made-in-console", notInCode},
		{"333333333333", "arn:aws:s3:::example-prod-made-in-console", attrib.Managed{}},
		{"111111111111", "arn:aws:ec2:us-east-1:111111111111:security-group/sg-010a1b2c3d4e5f6a7", inCode("aws_security_group.sg_0")},
		{"111111111111", "arn:aws:iam::111111111111:role/app-api-role", inCode("aws_iam_role.app_api_role")},
		{"111111111111", "arn:aws:iam::111111111111:role/not-in-state", notInCode},
		// An ARN's own account wins over the change's.
		{"111111111111", "arn:aws:iam::222222222222:role/app-api-role", attrib.Managed{}},
		{"111111111111", "not an arn", attrib.Managed{}},
	})
	s := tel.Snapshot()
	if s["states_read"] != 1 || s["instances_indexed"] != 15 || s["lookups"] != 8 || s["hits"] != 3 || s["misses"] != 2 || s["unknown"] != 3 || s["bytes_fetched"] == 0 {
		t.Errorf("telemetry = %v", s)
	}
}

// Modules, count and for_each keys, IAM paths, state without arn, data
// sources and other providers.
func TestAddresses(t *testing.T) {
	tel := &Telemetry{}
	x := load(t, tel, Source{Source: modulesState})
	check(t, x, []lookupCase{
		{"111111111111", "arn:aws:s3:::example-tf-managed", inCode("aws_s3_bucket.state_bucket")},
		{"111111111111", "arn:aws:s3:::example-tf-managed/some/object", inCode("aws_s3_bucket.state_bucket")},
		// No arn in state: found by type and id.
		{"111111111111", "arn:aws:ec2:us-east-1:111111111111:security-group/sg-0aaaaaaaaaaaaaaa1", inCode(`module.net.aws_security_group.web["a"]`)},
		{"111111111111", "arn:aws:ec2:us-west-2:111111111111:security-group/sg-0bbbbbbbbbbbbbbb2", inCode(`module.net.aws_security_group.web["b"]`)},
		// CloudTrail rows key IAM roles by name; state has the path.
		{"111111111111", "arn:aws:iam::111111111111:role/app-api", inCode(`module.app["api"].module.iam.aws_iam_role.this`)},
		{"111111111111", "arn:aws:iam::111111111111:role/service/app-api", inCode(`module.app["api"].module.iam.aws_iam_role.this`)},
		{"111111111111", "arn:aws:ec2:us-east-1:111111111111:instance/i-0123456789abcdef1", inCode("module.workers.aws_instance.worker[1]")},
		{"111111111111", "arn:aws:ssm:us-east-1:111111111111:parameter/app/db_url", inCode("aws_ssm_parameter.db_url")},
		{"111111111111", "arn:aws:rds:us-east-1:111111111111:db:example-main", inCode("aws_db_instance.main")},
		// A data source is read by Terraform, not managed by it.
		{"111111111111", "arn:aws:s3:::example-read-only", notInCode},
		{"111111111111", "arn:aws:s3:::example-tf-managed-not", notInCode},
		{"111111111111", "arn:aws:lambda:us-east-1:111111111111:function:odd", notInCode},
		{"111111111111", "arn:aws:ec2:us-east-1:111111111111:security-group/sg-0ffffffffffffffff", notInCode},
	})
	s := tel.Snapshot()
	if s["skipped_data_sources"] != 1 || s["skipped_not_aws"] != 1 || s["sensitive_dropped"] != 1 || s["no_arn_or_id"] != 2 || s["hits_by_id"] != 3 {
		t.Errorf("telemetry = %v", s)
	}
}

// Configured accounts replace derived ones; type+id matches are scoped to
// the accounts of their state, since IAM names repeat across accounts.
func TestAccountsAndConflicts(t *testing.T) {
	tel := &Telemetry{}
	x := load(t, tel, Source{Source: modulesState, Accounts: []string{"222222222222", "222222222222"}}, Source{Source: seState})
	if st := x.States(); strings.Join(st[0].Accounts, ",") != "222222222222" || st[0].AccountsDerived {
		t.Fatalf("states = %+v", st)
	}
	check(t, x, []lookupCase{
		{"222222222222", "arn:aws:ec2:us-east-1:222222222222:security-group/sg-0aaaaaaaaaaaaaaa1", inCode(`module.net.aws_security_group.web["a"]`)},
		{"111111111111", "arn:aws:ec2:us-east-1:111111111111:security-group/sg-0aaaaaaaaaaaaaaa1", notInCode},
		{"444444444444", "arn:aws:s3:::example-tf-managed", inCode("aws_s3_bucket.state_bucket")},
	})
	// One ARN at two addresses is a conflict (the first state wins); the
	// same ARN at the same address is not.
	y := New(tel)
	for _, s := range []string{`{"version":4,"resources":[{"mode":"managed","type":"aws_vpc","name":"a","instances":[{"attributes":{"arn":"arn:aws:ec2:us-east-1:111111111111:vpc/vpc-1","id":"vpc-1"}}]}]}`,
		`{"version":4,"resources":[{"mode":"managed","type":"aws_vpc","name":"b","instances":[{"attributes":{"arn":"arn:aws:ec2:us-east-1:111111111111:vpc/vpc-1","id":"vpc-1"}}]}]}`,
		`{"version":4,"resources":[{"mode":"managed","type":"aws_vpc","name":"a","instances":[{"attributes":{"arn":"arn:aws:ec2:us-east-1:111111111111:vpc/vpc-1","id":"vpc-1"}}]}]}`} {
		if err := y.Add("inline", strings.NewReader(s), nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := y.Lookup("", "arn:aws:ec2:us-east-1:111111111111:vpc/vpc-1"); got.Address != "aws_vpc.a" {
		t.Errorf("first state should win: %+v", got)
	}
	if tel.Snapshot()["conflicts"] != 1 {
		t.Errorf("conflicts = %d", tel.Snapshot()["conflicts"])
	}
	// The same role name, without an arn, in two accounts' states: each
	// account finds its own address.
	z := New(nil)
	for _, acct := range []string{"111111111111", "222222222222"} {
		s := `{"version":4,"resources":[{"mode":"managed","type":"aws_iam_role","name":"r` + acct[:1] + `","instances":[{"attributes":{"id":"deploy"}}]}]}`
		if err := z.Add(acct, strings.NewReader(s), []string{acct}); err != nil {
			t.Fatal(err)
		}
	}
	check(t, z, []lookupCase{
		{"111111111111", "arn:aws:iam::111111111111:role/deploy", inCode("aws_iam_role.r1")},
		{"222222222222", "arn:aws:iam::222222222222:role/deploy", inCode("aws_iam_role.r2")},
		{"333333333333", "arn:aws:iam::333333333333:role/deploy", attrib.Managed{}},
	})
}

// Sensitive attributes are never stored or logged: plant secret-looking
// values in attributes, sensitive attributes, an arn/id marked sensitive and
// outputs, and look for them in everything the index holds and reports.
func TestSecretsNeverStored(t *testing.T) {
	raw, err := os.ReadFile(modulesState)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(raw), planted); n < 7 {
		t.Fatalf("fixture should plant secrets, has %d", n)
	}
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	tel := &Telemetry{}
	x := load(t, tel, Source{Source: modulesState})
	for _, arn := range []string{"arn:aws:s3:::example-tf-managed", "arn:aws:iam::111111111111:user/PLANTED-SECRET-id-marked-sensitive", "x"} {
		log.Info("lookup", "result", x.Lookup("111111111111", arn))
	}
	// A broken state's error must not quote it either.
	_, perr := Load(context.Background(), []Source{{Source: "s3://b/k"}}, Options{Tel: tel, S3: fakeS3(map[string]string{"b/k": `{"version":4,"resources":[{"attributes":{"password":"PLANTED-SECRET-broken"`}).client})
	log.Error("load", "err", perr)
	states, _ := json.Marshal(x.States())
	snap, _ := json.Marshal(tel.Snapshot())
	dump := fmt.Sprintf("%#v %+v", x, *x)
	for name, s := range map[string]string{"index": dump, "states": string(states), "telemetry": string(snap), "log": logs.String()} {
		if strings.Contains(s, planted) || strings.Contains(s, "0c0ffee") || strings.Contains(s, "77aa88bb") {
			t.Errorf("%s holds a planted secret: %s", name, s)
		}
	}
	if perr == nil {
		t.Error("a truncated state should fail")
	}
	// The access key's id is marked sensitive, so it is not indexed.
	if got := x.Lookup("111111111111", "arn:aws:iam::111111111111:user/PLANTED-SECRET-id-marked-sensitive"); got.InCode {
		t.Errorf("sensitive id indexed: %+v", got)
	}
}

func TestSensitiveShapes(t *testing.T) {
	for _, c := range []struct {
		in       string
		arn, id  bool
		describe string
	}{
		{`[[{"type":"get_attr","value":"arn"}]]`, true, false, "1.x paths"},
		{`[{"value":[{"type":"get_attr","value":"id"}],"type":"path"}]`, false, true, "wrapped paths"},
		{`[[{"type":"index","value":{"value":0,"type":"number"}}]]`, false, false, "index step first"},
		{`[[]]`, false, false, "empty path"},
		{`[[{"type":"get_attr","value":7}]]`, false, false, "odd value"},
		{`["x"]`, false, false, "unknown path shape"},
		{`{"x":1}`, false, false, "unknown shape"},
	} {
		var s sensitive
		if err := json.Unmarshal([]byte(c.in), &s); err != nil || s.arn != c.arn || s.id != c.id {
			t.Errorf("%s: %+v %v", c.describe, s, err)
		}
	}
}

func TestErrors(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		src     Source
		content string
		want    string
	}{
		"missing file":   {src: Source{Source: "testdata/nope.tfstate"}, want: "no such file"},
		"not json":       {src: Source{Source: "s3://b/k"}, content: "terraform", want: "unreadable state"},
		"version 3":      {src: Source{Source: "s3://b/k"}, content: `{"version":3}`, want: "version 3, want 4"},
		"no version":     {src: Source{Source: "s3://b/k"}, content: `{}`, want: "version missing"},
		"empty source":   {src: Source{}, want: "needs a source"},
		"bad s3":         {src: Source{Source: "s3://bucket"}, want: "s3://bucket/key"},
		"region on file": {src: Source{Source: "a.tfstate", Region: "us-east-1"}, want: "only to s3://"},
		"bad account":    {src: Source{Source: "a.tfstate", Accounts: []string{"1234"}}, want: "12 digits"},
		"s3 missing":     {src: Source{Source: "s3://b/other"}, want: "NoSuchKey"},
	} {
		_, err := Load(ctx, []Source{c.src}, Options{Tel: &Telemetry{}, S3: fakeS3(map[string]string{"b/k": c.content}).client})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", name, err, c.want)
		}
	}
	_, err := Load(ctx, []Source{{Source: "s3://b/k"}}, Options{S3: func(context.Context, string) (S3Getter, error) { return nil, errors.New("no credentials") }})
	if err == nil || !strings.Contains(err.Error(), "no credentials") {
		t.Errorf("client error: %v", err)
	}
	_, err = Load(ctx, []Source{{Source: "s3://b/k"}}, Options{S3: fakeS3(map[string]string{"b/k": "x"}).client, Tel: nil})
	if !errors.Is(err, ErrFormat) {
		t.Errorf("format error should wrap ErrFormat: %v", err)
	}
}

// fakeS3 serves objects by bucket/key.
type fakeS3 map[string]string

func (f fakeS3) client(context.Context, string) (S3Getter, error) { return f, nil }

func (f fakeS3) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	body, ok := f[aws.ToString(in.Bucket)+"/"+aws.ToString(in.Key)]
	if !ok {
		return nil, errors.New("NoSuchKey")
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(strings.NewReader(body))}, nil
}

// Several states, one from S3 per region, and the real SDK client against
// a local S3 stand-in: the index only ever sends GetObject.
func TestS3(t *testing.T) {
	body, err := os.ReadFile(seState)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.Method != http.MethodGet || r.URL.Path != "/example-tfstate/prod/terraform.tfstate" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	regions := map[string]int{}
	newClient := func(_ context.Context, region string) (S3Getter, error) {
		regions[region]++
		return s3.New(s3.Options{Region: "us-east-1", BaseEndpoint: aws.String(srv.URL), UsePathStyle: true,
			Credentials: aws.AnonymousCredentials{}}), nil
	}
	tel := &Telemetry{}
	x, err := Load(context.Background(), []Source{
		{Source: "s3://example-tfstate/prod/terraform.tfstate", Region: "us-east-1"},
		{Source: modulesState},
		{Source: "s3://example-tfstate/prod/terraform.tfstate", Region: "us-east-1"},
	}, Options{Tel: tel, S3: newClient})
	if err != nil {
		t.Fatal(err)
	}
	if regions["us-east-1"] != 1 || len(x.States()) != 3 || x.States()[0].Source != "s3://example-tfstate/prod/terraform.tfstate" {
		t.Errorf("regions %v states %+v", regions, x.States())
	}
	for _, s := range seen {
		if !strings.HasPrefix(s, "GET ") {
			t.Errorf("index sent %s: read-only means GetObject only", s)
		}
	}
	check(t, x, []lookupCase{{"111111111111", "arn:aws:s3:::example-prod-logs", inCode("aws_s3_bucket.logs")}})
	if _, err := Load(context.Background(), []Source{{Source: "s3://example-tfstate/missing"}}, Options{S3: newClient}); err == nil {
		t.Error("a missing object should fail the load")
	}
}

func TestDefaultS3(t *testing.T) {
	// The developer's own AWS_PROFILE (or any AWS_ variable) must not reach
	// the SDK: a profile missing from the test's config file fails the load.
	t.Setenv("AWS_PROFILE", "developer-profile-not-in-the-test-config")
	t.Setenv("AWS_DEFAULT_PROFILE", "developer-profile-not-in-the-test-config")
	awsenvtest.Isolate(t)
	c, err := DefaultS3(context.Background(), "eu-west-1")
	if err != nil || c == nil {
		t.Fatalf("%v %v", c, err)
	}
	if c.(*s3.Client).Options().Region != "eu-west-1" {
		t.Error("region not applied")
	}
	t.Setenv("AWS_PROFILE", "missing-profile")
	if _, err := DefaultS3(context.Background(), ""); err == nil {
		t.Error("a missing profile should fail")
	}
}

func TestParseS3AndIDTypes(t *testing.T) {
	if b, k, ok := ParseS3("s3://b/a/b.tfstate"); !ok || b != "b" || k != "a/b.tfstate" {
		t.Error(b, k, ok)
	}
	for _, s := range []string{"b/k", "s3:///k", "s3://b/"} {
		if _, _, ok := ParseS3(s); ok {
			t.Errorf("%q parsed", s)
		}
	}
	if len(IDTypes()) != len(idTypeTable) || IDTypes()[0][2] != "aws_security_group" {
		t.Error(IDTypes())
	}
	if len(TelemetryFields()) != int(nCounters)+1 {
		t.Error("every counter documented")
	}
	var nilTel *Telemetry
	if nilTel.Snapshot() != nil {
		t.Error("nil telemetry snapshot")
	}
	if address(&rawResource{Type: "aws_x", Name: "n"}, json.RawMessage(`"a\"b"`)) != `aws_x.n["a\"b"]` {
		t.Error("string key quoting")
	}
	if s, a, r := keyParts("aws:short"); s+a+r != "" {
		t.Error("short key")
	}
	var v str
	if err := json.Unmarshal([]byte(`"\x"`), &v); err == nil {
		t.Error("bad string should fail")
	}
}

// Lookups from many goroutines (serve attributes per request).
func TestConcurrentLookups(t *testing.T) {
	x := load(t, &Telemetry{}, Source{Source: seState})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 200 {
				if !x.Lookup("111111111111", "arn:aws:s3:::example-prod-assets").InCode {
					t.Error("miss")
					return
				}
			}
		})
	}
	wg.Wait()
}

// BenchmarkLookup looks up a fixed mix of hits, id hits, misses and
// uncovered subjects with telemetry on and off: the counters must not slow
// lookups beyond the noise (AGENTS.md "Never taint the measurement").
func BenchmarkLookup(b *testing.B) {
	subjects := []string{
		"arn:aws:s3:::example-prod-assets",
		"arn:aws:iam::111111111111:role/app-api-role",
		"arn:aws:ec2:us-east-1:111111111111:security-group/sg-0aaaaaaaaaaaaaaa1",
		"arn:aws:s3:::example-prod-unmanaged",
		"arn:aws:lambda:us-east-1:111111111111:function:not-in-state",
		"arn:aws:iam::333333333333:role/elsewhere",
	}
	for _, mode := range []string{"telemetry=off", "telemetry=on"} {
		b.Run(mode, func(b *testing.B) {
			var tel *Telemetry
			if mode == "telemetry=on" {
				tel = &Telemetry{}
			}
			x, err := Load(context.Background(), []Source{{Source: seState}, {Source: modulesState}}, Options{Tel: tel})
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			i := 0
			for b.Loop() {
				_ = x.Lookup("111111111111", subjects[i%len(subjects)])
				i++
			}
		})
	}
}
