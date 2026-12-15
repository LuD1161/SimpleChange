package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
		`[`: "unexpected EOF",
	} {
		if _, err := Load(write(t, body), true); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", body, err, want)
		}
	}
	if len(Fields()) != 4 {
		t.Error("fields")
	}
}
