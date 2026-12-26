package rules

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/secret"
)

func TestNormKey(t *testing.T) {
	for in, want := range map[string]string{"client_secret": "clientsecret", "Client-Secret": "clientsecret", "clientSecret": "clientsecret", "DB_PASSWORD": "dbpassword", "plain": "plain"} {
		if got := normKey(in); got != want {
			t.Errorf("normKey(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestScanValue(t *testing.T) {
	const s = "zQ9vK2mL7pX4"
	for _, c := range []struct{ in, keep string }{
		{"export TOKEN=" + s, "export TOKEN="},
		{"DB_PASSWORD='" + s + "' ./run.sh", "./run.sh"},
		{"mysql --password=" + s + " -h db", "-h db"},
		{"https://example.com/x?X-Amz-Security-Token=" + s + "&a=1", "&a=1"},
		{"postgres://app:" + s + "@db.example.com/x", "@db.example.com/x"},
		{"-----BEGIN RSA PRIVATE KEY-----\nMIIE" + s + "\n-----END RSA PRIVATE KEY-----", ""},
		{"token ghp_" + s + s, "token "},
		{"github_pat_11ABCDEFG0" + s + "_" + s + s, ""},
		{"tok github_pat_11ABCDEFG0" + s + "_" + s + s + " end", " end"},
		{`"password" : "` + s + `"`, `"password" : "`},
		{"xoxb-1234-" + s, ""},
		{"sk_live_" + s + s, ""},
		{"AIzaSy" + s + s + s[:5] + "abcdefgh", ""},
		{`{"db_password": "` + s + `", "cut`, `{"db_password": "`},
		{"Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0." + s, "Bearer "},
	} {
		got, ok := scanValue(c.in)
		if !ok || strings.Contains(got, s) || !strings.Contains(got, ScrubbedText) || !strings.Contains(got, c.keep) {
			t.Errorf("scanValue(%q) = %q, %v", c.in, got, ok)
		}
	}
	for _, in := range []string{"", "arn:aws:iam::111111111111:role/x", "AKIAEXAMPLEKEY000001", "a=b", "ghost", "https://example.com/path?page=2", "passwordResetRequired"} {
		if got, ok := scanValue(in); ok || got != in {
			t.Errorf("scanValue(%q) = %q, %v: nothing to replace", in, got, ok)
		}
	}
}

func rawOf(t *testing.T, s *Set, src, name, rec string) string {
	t.Helper()
	c, err := s.RawRecord([]byte(rec), src, name, secret.NewHinter([]byte("0123456789abcdef0123456789abcdef")))
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(c.Record) {
		t.Fatalf("not JSON: %s", c.Record)
	}
	return string(c.Record)
}

func TestRawRecordFindsSecretsByShapeAndInsideJSON(t *testing.T) {
	s := MustDefault()
	const sec = "plantedQ7vXk2Lm9"
	for _, c := range []struct{ src, name, rec, keep string }{
		{"cognito-idp.amazonaws.com", "CreateIdentityProvider", `{"requestParameters":{"providerName":"Example","providerDetails":{"client_id":"abc","client_secret":"` + sec + `"}}}`, `"client_id":"abc"`},
		{"amplify.amazonaws.com", "CreateApp", `{"requestParameters":{"name":"example","environmentVariables":{"API_URL":"` + sec + `"}}}`, `"name":"example"`},
		{"states.amazonaws.com", "StartExecution", `{"requestParameters":{"stateMachineArn":"arn:aws:states:us-east-1:111111111111:stateMachine:x","input":"{\"note\":\"` + sec + `\"}"}}`, `stateMachine:x`},
		{"ssm.amazonaws.com", "SendCommand", `{"requestParameters":{"documentName":"AWS-RunShellScript","instanceIds":["i-0example"],"parameters":{"commands":["echo ` + sec + `"]}}}`, `"documentName":"AWS-RunShellScript"`},
		{"example.amazonaws.com", "PutThing", `{"requestParameters":{"doc":"{\"inner\":{\"db_password\":\"` + sec + `\"},\"keep\":\"yes\"}"}}`, `keep`},
		{"example.amazonaws.com", "PutThing", `{"requestParameters":{"script":"export API_TOKEN=` + sec + `; run"}}`, `; run`},
		{"example.amazonaws.com", "PutThing", `{"requestParameters":{"pass\u0077ord":"` + sec + `","client_\u0073ecret":"` + sec + `x","keep":"yes"}}`, `"keep":"yes"`},
		{"example.amazonaws.com", "PutThing", `{"requestParameters":{"doc":"{\"apiToken\":\"` + sec + `\",\"cut"}}`, `apiToken`},
	} {
		got := rawOf(t, s, c.src, c.name, c.rec)
		if strings.Contains(got, sec) || !strings.Contains(got, c.keep) {
			t.Errorf("%s %s: %s", c.src, c.name, got)
		}
	}
	// A string that is not JSON and holds no secret shape is kept as is.
	in := `{"requestParameters":{"description":"{not json","policy":"{\"Version\":\"2012-10-17\"}"}}`
	if got := rawOf(t, s, "example.amazonaws.com", "PutThing", in); got != in {
		t.Errorf("changed a copy with nothing to redact:\n%s", got)
	}
}

func TestRedactValue(t *testing.T) {
	s := MustDefault()
	h := secret.NewHinter([]byte("0123456789abcdef0123456789abcdef"))
	const sec = "plantedQ7vXk2Lm9"
	v := json.RawMessage(`{"items":[{"key":"db_password","value":"` + sec + `"},{"key":"env","value":"prod"}]}`)
	got, ok := s.RedactValue(v, h)
	if !ok || strings.Contains(string(got), sec) || !strings.Contains(string(got), `"value":"prod"`) {
		t.Errorf("RedactValue(tags) = %s, %v", got, ok)
	}
	plain := json.RawMessage(`{"items":[{"key":"env","value":"prod"}]}`)
	if got, ok := s.RedactValue(plain, h); ok || string(got) != string(plain) {
		t.Errorf("RedactValue(plain) = %s, %v", got, ok)
	}
}

func TestScanFlagsMatchPatterns(t *testing.T) {
	if len(scanFlags) != len(valueScans) {
		t.Fatalf("%d flags for %d patterns", len(scanFlags), len(valueScans))
	}
}
