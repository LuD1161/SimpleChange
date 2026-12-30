package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad(t *testing.T) {
	p := write(t, Example)
	c, err := Load(p, true)
	if err != nil {
		t.Fatal(err)
	}
	st := c.Terraform.States
	if len(st) != 2 || st[0].Source != filepath.Join(filepath.Dir(p), "states/network.tfstate") ||
		st[1].Source != "s3://example-tfstate/prod/terraform.tfstate" || st[1].Region != "us-east-1" || st[1].Accounts[0] != "111111111111" {
		t.Errorf("%+v", st)
	}
	abs := write(t, `{"terraform":{"states":[{"source":"/abs/x.tfstate"}]}}`)
	if c, err := Load(abs, true); err != nil || c.Terraform.States[0].Source != "/abs/x.tfstate" {
		t.Errorf("%+v %v", c, err)
	}
}

func TestMissing(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none.json")
	if c, err := Load(missing, false); err != nil || len(c.Terraform.States) != 0 {
		t.Errorf("default missing file: %+v %v", c, err)
	}
	if _, err := Load(missing, true); err == nil {
		t.Error("an explicit missing file should fail")
	}
}

func TestInvalid(t *testing.T) {
	for body, want := range map[string]string{
		`{"terraform":{"state":[]}}`:                     "unknown field",
		`{"terraform":{"states":[{"source":"s3://b"}]}}`: "s3://bucket/key",
		`{"terraform":{"states":[{}]}}`:                  "needs a source",
		`{} {}`:                                          "more than one",
		`{"terraform":{"states":[{"source":"a","accounts":["1"]}]}}`: "12 digits",
		`[`:                             "unexpected EOF",
		`{"database":{"max_conns":-1}}`: "max_conns",
		`{"database":{"connect_timeout":"soon"}}`:                                                             "connect_timeout",
		`{"database":{"migrate_lock_timeout":"-1s"}}`:                                                         "must be positive",
		`{"database":{"runtime_role":"x; DROP TABLE y"}}`:                                                     "runtime_role",
		`{"retention":{"session_grace":"0s"}}`:                                                                "session_grace",
		`{"retention":{"session_grace":"a day"}}`:                                                             "session_grace",
		`{"retention":{"session_prune_min_expired":1}}`:                                                       "session_prune_min_expired",
		`{"retention":{"session_prune_min_expired":-0.1}}`:                                                    "session_prune_min_expired",
		`{"ignored_calls":{"add":[{"event_source":"states","event_name":"StartExecution"}]}}`:                 "event_source",
		`{"ignored_calls":{"add":[{"event_source":"states.amazonaws.com","event_name":"Start Execution"}]}}`:  "event_name",
		`{"ignored_calls":{"add":[{"event_source":"states.amazonaws.com","event_name":""}]}}`:                 "event_name",
		`{"ignored_calls":{"keep":[{"event_source":"ecr.amazonaws.com","event_name":"PutImage","why":"x"}]}}`: "only read for added",
		`{"ignored_calls":{"add":[{"event_source":"ecr.amazonaws.com","event_name":"PutImage"}],"keep":[{"event_source":"ecr.amazonaws.com","event_name":"PutImage"}]}}`: "already listed in ignored_calls.add",
		`{"ignored_calls":{"add":[{"event_source":"ecr.amazonaws.com","event_name":"PutImage"},{"event_source":"ecr.amazonaws.com","event_name":"PutImage"}]}}`:          "already listed",
		`{"ignored_calls":{"drop":[]}}`:   "unknown field",
		`{"raw_records":{"mode":"none"}}`: "raw_records.mode",
	} {
		if _, err := Load(write(t, body), true); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}
	if len(Fields()) != 16 {
		t.Error("fields")
	}
}

func TestSessionGrace(t *testing.T) {
	if g := (Retention{}).Grace(); g != DefaultSessionGrace {
		t.Errorf("default: %v", g)
	}
	c, err := Load(write(t, Example), true)
	if err != nil || c.Retention.Grace() != 24*time.Hour {
		t.Fatalf("example: %v %v", c.Retention.Grace(), err)
	}
	c, err = Load(write(t, `{"retention":{"session_grace":"72h"}}`), true)
	if err != nil || c.Retention.Grace() != 72*time.Hour {
		t.Fatalf("72h: %v %v", c.Retention.Grace(), err)
	}
}

func TestSessionPruneMinExpired(t *testing.T) {
	if m := (Retention{}).MinExpired(); m != DefaultSessionPruneMinExpired {
		t.Errorf("default: %v", m)
	}
	for body, want := range map[string]float64{Example: 0.1, `{"retention":{"session_prune_min_expired":0}}`: 0, `{"retention":{"session_prune_min_expired":0.25}}`: 0.25} {
		c, err := Load(write(t, body), true)
		if err != nil || c.Retention.MinExpired() != want {
			t.Errorf("%s: %v %v, want %v", body, c.Retention.MinExpired(), err, want)
		}
	}
}

func TestDatabase(t *testing.T) {
	var d Database
	if c, l := d.Timeouts(); c != DefaultConnectTimeout || l != DefaultMigrateLockTimeout || d.Conns() != DefaultMaxConns {
		t.Errorf("defaults: %v %v %d", c, l, d.Conns())
	}
	c, err := Load(write(t, Example), true)
	if err != nil {
		t.Fatal(err)
	}
	d = c.Database
	d.ConnectTimeout, d.MaxConns = "3s", 9
	if c, l := d.Timeouts(); c != 3*time.Second || l != time.Minute || d.Conns() != 9 || d.RuntimeRole != "simplechange_runtime" {
		t.Errorf("set: %v %v %d %q", c, l, d.Conns(), d.RuntimeRole)
	}
}

func TestRetention(t *testing.T) {
	for doc, want := range map[string]int{`{}`: DefaultRetentionMonths, `{"retention":{"months":0}}`: 0, `{"retention":{"months":84}}`: 84} {
		var c Config
		if err := Parse(strings.NewReader(doc), &c); err != nil || c.Retention.Window() != want {
			t.Errorf("%s: %d %v, want %d", doc, c.Retention.Window(), err, want)
		}
	}
	for _, doc := range []string{`{"retention":{"months":-1}}`, `{"retention":{"months":1201}}`, `{"retention":{"days":90}}`} {
		var c Config
		if err := Parse(strings.NewReader(doc), &c); err == nil {
			t.Errorf("%s accepted", doc)
		}
	}
}

func TestUpdateCheckAllowed(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none.json")
	for _, c := range []struct {
		path     string
		explicit bool
		want     bool
	}{
		{missing, false, true}, // the default file, absent
		{missing, true, false}, // an explicit file that is missing
		{write(t, `{}`), true, true},
		{write(t, `{"update_check": true}`), true, true},
		{write(t, `{"update_check": false}`), true, false},
		{write(t, `{"update_check": `), true, false}, // broken: never send
	} {
		if got := UpdateCheckAllowed(c.path, c.explicit); got != c.want {
			t.Errorf("%s explicit=%v: %v, want %v", c.path, c.explicit, got, c.want)
		}
	}
	var cfg Config
	if err := Parse(strings.NewReader(`{"update_check": false}`), &cfg); err != nil || cfg.UpdateCheck == nil || *cfg.UpdateCheck {
		t.Errorf("parse: %+v %v", cfg.UpdateCheck, err)
	}
}

func TestIgnoredCallsExample(t *testing.T) {
	c, err := Load(write(t, Example), true)
	if err != nil {
		t.Fatal(err)
	}
	ic := c.IgnoredCalls
	if len(ic.Add) != 1 || ic.Add[0].EventSource != "states.amazonaws.com" || ic.Add[0].EventName != "StartExecution" || ic.Add[0].Why == "" ||
		len(ic.Keep) != 1 || ic.Keep[0].EventName != "CompleteLayerUpload" {
		t.Errorf("example ignored_calls: %+v", ic)
	}
}
