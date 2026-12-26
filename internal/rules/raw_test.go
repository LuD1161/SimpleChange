package rules

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/secret"
)

// Every value here is synthetic.
const (
	rawSecretA = "EXAMPLEsecretVALUEaaaa0001" // 26 chars
	rawSecretB = "EXAMPLEnestedSECRETbbbb0002"
	rawSecretC = "EXAMPLEresponseKEYcccc0003"
	rawSecretD = "EXAMPLEparamVALUEdddd0004"
	rawSecretE = "EXAMPLEenvVALUEeeee0005"
	rawSecretF = "EXAMPLEpairVALUEffff0006"
	rawSecretG = "EXAMPLEcontainsKEYgggg0007"
	rawSecretH = "EXAMPLElistSECREThhhh0008"
)

var rawSecrets = []string{rawSecretA, rawSecretB, rawSecretC, rawSecretD, rawSecretE, rawSecretF, rawSecretG, rawSecretH}

const rawFixture = `{"eventVersion":"1.10","eventID":"r1","password":"` + rawSecretA + `",
 "requestParameters":{"name":"example-param","value":"` + rawSecretD + `","Big":12345678901234567890,"f":1.50,
  "nested":{"deeper":[{"SecretAccessKey":"` + rawSecretB + `"}]},
  "environment":{"variables":{"DB_URL":"` + rawSecretE + `"}},
  "parameters":[{"parameterKey":"DbPassword","parameterValue":"` + rawSecretF + `"},{"parameterKey":"InstanceType","parameterValue":"t3.micro"}],
  "tags":[{"key":"Environment","value":"prod"}],
  "dbPassword":"` + rawSecretG + `",
  "privateKey":["` + rawSecretH + `"],
  "newPassword":"HIDDEN_DUE_TO_SECURITY_REASONS","oldPassword":null},
 "responseElements":{"accessKey":{"accessKeyId":"AKIAEXAMPLE0000000001","secretAccessKey":"` + rawSecretC + `"}}}`

func rawRules(t *testing.T) *Set {
	t.Helper()
	return MustDefault()
}

func TestRawRecordRedactsAtEveryDepth(t *testing.T) {
	s := rawRules(t)
	h := secret.NewHinter([]byte("0123456789abcdef0123456789abcdef"))
	// PutParameter's requestParameters.value is one of its event_fields.
	c, err := s.RawRecord([]byte(rawFixture), "ssm.amazonaws.com", "PutParameter", h)
	if err != nil {
		t.Fatal(err)
	}
	got := string(c.Record)
	for _, sec := range rawSecrets {
		if strings.Contains(got, sec) {
			t.Errorf("copy holds secret %q:\n%s", sec, got)
		}
	}
	if !json.Valid(c.Record) || c.Truncated || c.Bytes != len(c.Record) {
		t.Fatalf("copy %+v", c)
	}
	// A string secret is the very hint a row stores.
	for _, v := range []string{rawSecretA, rawSecretB, rawSecretC, rawSecretD, rawSecretF, rawSecretG} {
		hb, _ := json.Marshal(h.Hint(v, s.SecretHint))
		if !strings.Contains(got, string(hb)) {
			t.Errorf("no row hint %s for a secret in:\n%s", hb, got)
		}
	}
	for _, want := range []string{
		`"environment":{"simplechange_redacted":"value not stored"}`, // redact_fields, whatever it holds
		`"privateKey":{"simplechange_redacted":"value not stored"}`,  // a list under a secret name is never hinted
		`"newPassword":"HIDDEN_DUE_TO_SECURITY_REASONS"`,             // the source's placeholder is not the secret
		`"oldPassword":null`,
		`{"parameterKey":"InstanceType","parameterValue":"t3.micro"}`, // a pair whose name is not secret
		`{"key":"Environment","value":"prod"}`,                        // a redact_fields name is not a pair secret
		`"name":"example-param"`,
		`"accessKeyId":"AKIAEXAMPLE0000000001"`,
		`"Big":12345678901234567890,"f":1.50`, // numbers exactly as read
	} {
		if !strings.Contains(got, want) {
			t.Errorf("copy lacks %s:\n%s", want, got)
		}
	}
	// Keys keep the record's order.
	if i, j := strings.Index(got, `"eventVersion"`), strings.Index(got, `"responseElements"`); i != 1 || j < i {
		t.Errorf("key order changed:\n%s", got)
	}

	// For another call, that field is a plain field; every other secret is
	// still replaced. Without a hinter, secrets are markers.
	c2, _ := s.RawRecord([]byte(rawFixture), "example.amazonaws.com", "NoSuchCall", nil)
	if !strings.Contains(string(c2.Record), rawSecretD) {
		t.Error("a field only one call marks secret was redacted for another call")
	}
	for _, sec := range []string{rawSecretA, rawSecretB, rawSecretC, rawSecretE, rawSecretF, rawSecretG, rawSecretH} {
		if strings.Contains(string(c2.Record), sec) {
			t.Errorf("no-hinter copy holds %q", sec)
		}
	}
	if strings.Contains(string(c2.Record), `"fp":`) {
		t.Error("a hint without a hinter")
	}
}

// Characters a terminal or a page could act on are written as escapes.
func TestRawRecordEscapesUnprintable(t *testing.T) {
	s := MustDefault()
	in := "{\"a\":\"x\\u001b[31my\\u009bz\u202ew\\u2028\",\"\\u001bkey\":\"\U0001F600\",\"q\":\"<b>&\\\"\\\\\"}"
	c, err := s.RawRecord([]byte(in), "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	got := string(c.Record)
	want := `{"a":"x\u001b[31my\u009bz\u202ew\u2028","\u001bkey":"` + "\U0001F600" + `","q":"<b>&\"\\"}`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	for _, r := range got {
		if r < 0x20 || (r >= 0x7f && r < 0xa0) || r == 0x202e {
			t.Errorf("unescaped %U in %q", r, got)
		}
	}
	var back map[string]string
	if err := json.Unmarshal(c.Record, &back); err != nil || back["\x1bkey"] != "\U0001F600" {
		t.Errorf("escapes do not decode back: %v %v", back, err)
	}
	// A rune above the BMP that is not printable is a surrogate pair.
	c, _ = s.RawRecord([]byte("{\"a\":\"\U000E0001\"}"), "", "", nil)
	if string(c.Record) != `{"a":"\udb40\udc01"}` {
		t.Errorf("tag character: %s", c.Record)
	}
}

func TestRawRecordTruncates(t *testing.T) {
	s, err := Load(bytes.Replace(awsCloudTrail, []byte(`"max_bytes": 262144`), []byte(`"max_bytes": 4096`), 1))
	if err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("x", 5000)
	in := `{"eventID":"t1","eventName":"PutBucketPolicy","requestParameters":{"policy":"` + big + `"},"password":"` + rawSecretA + `"}`
	c, err := s.RawRecord([]byte(in), "", "", secret.NewHinter([]byte("k")))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Truncated || len(c.Record) > 4096 || c.Bytes <= 4096 || !json.Valid(c.Record) {
		t.Fatalf("truncated %+v (%d bytes)", c.Truncated, len(c.Record))
	}
	got := string(c.Record)
	if strings.Contains(got, big[:100]) || strings.Contains(got, rawSecretA) ||
		!strings.Contains(got, `"eventID":"t1"`) || !strings.Contains(got, `"fields_left_out":["requestParameters"]`) {
		t.Errorf("truncated copy:\n%s", got)
	}
	// Nothing small to keep: only the marker.
	c, _ = s.RawRecord([]byte(`["`+big+`"]`), "", "", nil)
	if !c.Truncated || !strings.HasPrefix(string(c.Record), `{"simplechange_truncated":`) || !strings.Contains(string(c.Record), `"fields_left_out":["*"]`) {
		t.Errorf("list: %s", c.Record)
	}
	many := `{"eventID":"t2"`
	for i := range 40 {
		many += `,"f` + strings.Repeat("y", i) + `":"` + strings.Repeat("z", 1500) + `"`
	}
	c, _ = s.RawRecord([]byte(many+"}"), "", "", nil)
	if !c.Truncated || len(c.Record) > 4096 || !strings.Contains(string(c.Record), `"fields_left_out":["*"]`) {
		t.Errorf("many small fields: %d bytes %s", len(c.Record), c.Record[:min(200, len(c.Record))])
	}
}

func TestRawRecordRejects(t *testing.T) {
	s := MustDefault()
	for _, bad := range []string{``, `{`, `{"a":1} {"b":2}`, `{"a":1}x`, `[1,`, `nul`, `"x`, `{"a":tru}`,
		`{"a":1,}`, `[1,]`, `{"a"}`, `{1:2}`, `"\x"`, `"\u12"`, `01`, `1.`, `-`, `1e`, `{"password":}`, `{"password":"x"`, "\"a\x01\"", `]`, `{"a":1]`, `[1}`,
		`{"password":{"a":1]}`, `{"password":[}`} {
		if _, err := s.RawRecord([]byte(bad), "", "", nil); err == nil {
			t.Errorf("RawRecord(%q) accepted", bad)
		}
	}
	for _, ok := range []string{`{}`, `[]`, `1`, `"s"`, `true`, `null`, ` {"a" : [ 1 , 2 ] } `} {
		if c, err := s.RawRecord([]byte(ok), "", "", nil); err != nil || !json.Valid(c.Record) {
			t.Errorf("RawRecord(%q) = %s %v", ok, c.Record, err)
		}
	}
}

func TestRawPolicyValidate(t *testing.T) {
	for _, p := range []RawRecordPolicy{
		{MaxBytes: 100},
		{RedactFields: []string{" "}},
		{RedactKeyContains: []string{""}},
		{PairNameKeys: []string{"key"}},
		{PairValueKeys: []string{"value"}},
	} {
		if err := p.validate(); err == nil {
			t.Errorf("accepted %+v", p)
		}
	}
	p := RawRecordPolicy{}
	if err := p.validate(); err != nil || p.MaxBytes != DefaultRawMaxBytes {
		t.Errorf("default %+v %v", p, err)
	}
	// A rule set without raw_record still redacts and caps.
	s, err := Load([]byte(`{"source":"x","version":1,"secret_fields":["password"],"entity_types":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if c, _ := s.RawRecord([]byte(`{"password":"`+rawSecretA+`"}`), "", "", nil); strings.Contains(string(c.Record), rawSecretA) {
		t.Error("no raw_record: secret kept")
	}
	if _, err := Load([]byte(`{"source":"x","version":1,"secret_fields":["password"],"raw_record":{"max_bytes":10}}`)); err == nil {
		t.Error("a tiny max_bytes was accepted")
	}
}

// A field a rule's change marks secret is secret in that call's records,
// at its path only, and a list step matches every element.
func TestRawRecordRuleSecretPaths(t *testing.T) {
	s, err := Load([]byte(`{"source":"x","version":1,"secret_fields":["password"],
	 "raw_record":{"event_fields":[{"event_source":"a.example.com","event_name":"Put","fields":["requestParameters.items[].token"]}]},
	 "entity_types":{"thing":{"summary":"thing","streams":["management"]}},
	 "events":[{"event_source":"a.example.com","event_name":"Put","change":true,"action":"update","rows":[{"entity_type":"thing",
	   "subject":{"template":"arn:{partition}:a:::{requestParameters.name}"},
	   "changes":[{"path":"value","after":"requestParameters.value","secret":true},{"path":"name","after":"requestParameters.name"}]}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	in := `{"requestParameters":{"name":"n1","value":"` + rawSecretA + `","items":[{"token":"` + rawSecretB + `"},{"token":"` + rawSecretC + `"}],"other":{"value":"plain-1","token":"plain-2"}}}`
	c, err := s.RawRecord([]byte(in), "a.example.com", "Put", nil)
	if err != nil {
		t.Fatal(err)
	}
	got := string(c.Record)
	for _, sec := range []string{rawSecretA, rawSecretB, rawSecretC} {
		if strings.Contains(got, sec) {
			t.Errorf("holds %q: %s", sec, got)
		}
	}
	for _, want := range []string{`"name":"n1"`, `"other":{"value":"plain-1","token":"plain-2"}`} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %s: %s", want, got)
		}
	}
	for _, bad := range []string{
		`{"event_fields":[{"event_source":"a","event_name":"b"}]}`,
		`{"event_fields":[{"event_source":"a","event_name":"b","fields":["nope"]}]}`,
	} {
		if _, err := Load([]byte(`{"source":"x","version":1,"secret_fields":["password"],"raw_record":` + bad + `}`)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// Over the 2,000-record benchmark corpus: every copy is valid JSON, and a
// record with nothing to redact is the same JSON value as the input.
func TestRawRecordCorpusIdentity(t *testing.T) {
	s := MustDefault()
	f, err := os.Open("../../testdata/corpus/aws-2000.jsonl.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 1<<20), 1<<22)
	n, same := 0, 0
	for sc.Scan() {
		line := sc.Bytes()
		var probe struct{ EventSource, EventName string }
		_ = json.Unmarshal(line, &probe)
		c, err := s.RawRecord(line, probe.EventSource, probe.EventName, secret.NewHinter([]byte("k")))
		if err != nil || !json.Valid(c.Record) {
			t.Fatalf("record %d: %v\n%s", n, err, c.Record)
		}
		n++
		if bytes.Contains(c.Record, []byte(`"simplechange_redacted"`)) || bytes.Contains(c.Record, []byte(`"fp":"fp:`)) {
			continue
		}
		var a, b any
		_ = json.Unmarshal(line, &a)
		_ = json.Unmarshal(c.Record, &b)
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("record %d changed:\n%s\n%s", n, line, c.Record)
		}
		same++
	}
	if n < 2000 || same < 1900 {
		t.Errorf("%d records, %d unchanged", n, same)
	}
}

func BenchmarkRawRecord(b *testing.B) {
	s := MustDefault()
	h := secret.NewHinter([]byte("k"))
	in := []byte(rawFixture)
	b.SetBytes(int64(len(in)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := s.RawRecord(in, "ssm.amazonaws.com", "PutParameter", h); err != nil {
			b.Fatal(err)
		}
	}
}

// With a verbatim hinter (redaction off) the copy keeps every value, the
// same JSON as the record, and is marked unredacted; value redaction and
// the value scan pass values through.
func TestRawRecordVerbatim(t *testing.T) {
	s := rawRules(t)
	h := secret.NewVerbatim([]byte("0123456789abcdef0123456789abcdef"))
	if !h.Verbatim() || secret.NewHinter(nil).Verbatim() || (*secret.Hinter)(nil).Verbatim() {
		t.Fatal("Verbatim")
	}
	c, err := s.RawRecord([]byte(rawFixture), "ssm.amazonaws.com", "PutParameter", h)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Unredacted || c.Scrubbed != 0 || c.Truncated {
		t.Errorf("copy %+v", c)
	}
	for _, sec := range rawSecrets {
		if !strings.Contains(string(c.Record), sec) {
			t.Errorf("verbatim copy lacks %q", sec)
		}
	}
	var want, got any
	if json.Unmarshal([]byte(rawFixture), &want) != nil || json.Unmarshal(c.Record, &got) != nil || !reflect.DeepEqual(want, got) {
		t.Errorf("verbatim copy differs from the record:\n%s", c.Record)
	}
	v := json.RawMessage(`{"password":"` + rawSecretA + `","cmd":"export TOKEN=` + rawSecretB + `"}`)
	if out, changed := s.RedactValue(v, h); changed || string(out) != string(v) {
		t.Errorf("RedactValue verbatim: %s %v", out, changed)
	}
	d, err := s.RawRecord([]byte(rawFixture), "ssm.amazonaws.com", "PutParameter", secret.NewHinter([]byte("0123456789abcdef0123456789abcdef")))
	if err != nil || d.Unredacted {
		t.Errorf("redacted copy marked unredacted: %v", err)
	}
}
