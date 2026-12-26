package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/rules"
	"github.com/LuD1161/SimpleChange/internal/secret"
)

// secretRules is a synthetic rule set that records secret fields, which the
// built-in AWS rule set does not: a password (secret by name) and an SSM
// parameter value (secret by the rule's flag).
const secretRules = `{"source":"aws.cloudtrail","version":1,"secret_fields":["password"],
	"secret_hint":{"edges_min_len":20,"last_only_min_len":12,"chars":4,"not_in_log_markers":["HIDDEN_DUE_TO_SECURITY_REASONS"]},
	"entity_types":{"iam_user":{"streams":["management"]},"ssm_parameter":{"streams":["management"]}},
	"events":[
	 {"event_source":"iam.amazonaws.com","event_name":"UpdateLoginProfile","change":true,"action":"update","rows":[{"entity_type":"iam_user",
	  "subject":{"template":"arn:{partition}:iam::{recipientAccountId}:user/{requestParameters.userName}"},
	  "changes":[{"path":"password","after":"requestParameters.password"}]}]},
	 {"event_source":"ssm.amazonaws.com","event_name":"PutParameter","change":true,"action":"update","rows":[{"entity_type":"ssm_parameter",
	  "subject":{"template":"arn:{partition}:ssm:{awsRegion}:{recipientAccountId}:parameter/{requestParameters.name}"},
	  "changes":[{"path":"value","after":"requestParameters.value","secret":true}]}]}]}`

// No raw secret value reaches the state, the telemetry, the export, the
// fingerprint key's neighbours or any output, and the same value is found
// again by its fingerprint. Every value is synthetic.
func TestSecretHintsNeverLeak(t *testing.T) {
	rs, err := rules.Load([]byte(secretRules))
	if err != nil {
		t.Fatal(err)
	}
	old := loadRules
	loadRules = func() (*rules.Set, error) { return rs, nil }
	t.Cleanup(func() { loadRules = old })
	t.Setenv(secret.EnvKey, "")

	const (
		long  = "ghp_EXAMPLEsecretVALUE0000a1b2" // 30 chars: first and last 4
		mid   = "EXAMPLEpw12345x"                // 15 chars: last 4
		short = "pinEX123"                       // 8 chars: length only
	)
	dir := t.TempDir()
	state, tel, in, out := filepath.Join(dir, "st", "s.jsonl"), filepath.Join(dir, "tel.jsonl"), filepath.Join(dir, "in.jsonl"), filepath.Join(dir, "pred.jsonl")
	rec := func(id, ts, src, name, params string) string {
		return `{"eventVersion":"1.10","eventID":"` + id + `","eventTime":"2026-10-25T00:` + ts + `Z","eventSource":"` + src + `.amazonaws.com","eventName":"` + name +
			`","awsRegion":"us-east-1","recipientAccountId":"111111111111","userIdentity":{"type":"Root","arn":"arn:aws:iam::111111111111:root"},"requestParameters":{` + params + `}}`
	}
	recs := []string{
		rec("p1", "00:00", "iam", "UpdateLoginProfile", `"userName":"example-user","password":"`+short+`"`),
		rec("p2", "00:01", "iam", "UpdateLoginProfile", `"userName":"example-user","password":"`+long+`"`),
		rec("p3", "00:02", "iam", "UpdateLoginProfile", `"userName":"example-user","password":"HIDDEN_DUE_TO_SECURITY_REASONS"`),
		rec("p4", "00:03", "iam", "UpdateLoginProfile", `"userName":"other-user","password":"`+mid+`"`),
		rec("s1", "00:04", "ssm", "PutParameter", `"name":"example-token","value":"`+long+`"`),
	}
	if err := os.WriteFile(in, []byte(strings.Join(recs, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	var outputs []string
	runOK := func(args ...string) result {
		t.Helper()
		r := sc(t, args...)
		if r.code != 0 {
			t.Fatalf("%v: %d %s", args, r.code, r.stderr)
		}
		outputs = append(outputs, r.stdout, r.stderr)
		return r
	}
	runOK("timeline", "ingest", "--state", state, "--telemetry", tel, "--in", in)
	user := "arn:aws:iam::111111111111:user/example-user"
	show := runOK("timeline", "show", "--state", state, "--telemetry", tel, "--entity", user)
	verbose := runOK("timeline", "show", "--state", state, "--telemetry", tel, "--entity", user, "-v")
	runOK("timeline", "show", "--state", state, "--telemetry", tel, "--entity", user, "--json")
	other := runOK("timeline", "show", "--state", state, "--telemetry", tel, "--entity", "arn:aws:iam::111111111111:user/other-user")
	runOK("timeline", "export", "--state", state, "--telemetry", tel, "--out", out)

	h := secret.NewHinter(mustKey(t, filepath.Dir(state)))
	fpLong, fpShort := h.Fingerprint(long), h.Fingerprint(short)
	for _, want := range []string{
		"password: unknown (before our first record of it) -> <secret: 8 chars, " + fpShort[:7] + "…>",
		"password: <secret: 8 chars, " + fpShort[:7] + "…> -> <secret: 30 chars, ghp_…a1b2, " + fpLong[:7] + "…>",
		"password: <secret: 30 chars, ghp_…a1b2, " + fpLong[:7] + "…> -> value not in the log",
	} {
		if !strings.Contains(show.stdout, want) {
			t.Errorf("show lacks %q:\n%s", want, show.stdout)
		}
	}
	if !strings.Contains(verbose.stdout, "<secret: 30 chars, ghp_…a1b2, "+fpLong+">") {
		t.Errorf("verbose lacks the full fingerprint:\n%s", verbose.stdout)
	}
	if !strings.Contains(other.stdout, "<secret: 15 chars, …345x, ") {
		t.Errorf("mid-length hint:\n%s", other.stdout)
	}

	// The short fingerprint the default view prints finds the password and
	// the SSM parameter that hold the same value, and nothing else.
	found := runOK("timeline", "find", "--state", state, "--telemetry", tel, "--fp", fpLong[:7])
	lines := strings.Split(strings.TrimSpace(found.stdout), "\n")
	if len(lines) != 2 || !strings.Contains(found.stdout, user+"  UpdateLoginProfile  password: <secret: 30 chars") ||
		!strings.Contains(found.stdout, "parameter/example-token  PutParameter  value: <secret: 30 chars, ghp_…a1b2, "+fpLong+">") {
		t.Errorf("find:\n%s", found.stdout)
	}
	for _, bad := range []string{"", "3f9c", "fp:3f", "fp:zzzz"} {
		if r := sc(t, "timeline", "find", "--state", state, "--telemetry", "off", "--fp", bad); r.code != 2 {
			t.Errorf("--fp %q: code %d", bad, r.code)
		}
	}

	broken := filepath.Join(dir, "broken.jsonl")
	if err := os.WriteFile(broken, []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "timeline", "find", "--state", broken, "--telemetry", "off", "--fp", fpLong[:7]); r.code != 1 {
		t.Errorf("find on a broken state: code %d", r.code)
	}

	// Scan everything written for the raw values and the key.
	keyHex, err := os.ReadFile(filepath.Join(filepath.Dir(state), secret.KeyFile))
	if err != nil {
		t.Fatal(err)
	}
	// The timeline is in the default SQLite store beside the state file.
	for _, p := range []string{defaultDBPath(state), tel, out} {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		outputs = append(outputs, string(b))
	}
	for i, o := range outputs {
		for _, raw := range []string{long, mid, short, strings.TrimSpace(string(keyHex))} {
			if strings.Contains(o, raw) {
				t.Errorf("output %d holds a secret or the key (%d bytes):\n%s", i, len(raw), o)
			}
		}
	}
	if b, _ := os.ReadFile(tel); !strings.Contains(string(b), `"secrets_hinted":4`) || !strings.Contains(string(b), `"secrets_not_in_log":1`) {
		t.Errorf("telemetry lacks the secret counters:\n%s", b)
	}
	if st, err := os.Stat(filepath.Join(filepath.Dir(state), secret.KeyFile)); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
		t.Errorf("key file: %v %v", st, err)
	}

	// A key file others can read stops the ingest, and the error names the fix.
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(filepath.Dir(state), secret.KeyFile), 0o644); err != nil {
			t.Fatal(err)
		}
		if r := sc(t, "timeline", "ingest", "--state", state, "--telemetry", "off", "--in", in); r.code != 1 || !strings.Contains(r.stderr, "chmod 600") {
			t.Errorf("readable key: %d %s", r.code, r.stderr)
		}
	}
}

func mustKey(t *testing.T, dir string) []byte {
	t.Helper()
	k, err := secret.LoadKey(dir, func(string) string { return "" })
	if err != nil {
		t.Fatal(err)
	}
	return k
}
