package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/attrib"
)

// The state SimpleEvents writes for its fictional company, and a state
// with modules and planted secrets.
var (
	seState, _      = filepath.Abs("../tfstate/testdata/simple-events-111111111111.tfstate")
	modulesState, _ = filepath.Abs("../tfstate/testdata/modules.tfstate")
)

func writeConfig(t *testing.T, dir string, states ...string) string {
	t.Helper()
	var src []map[string]any
	for _, s := range states {
		src = append(src, map[string]any{"source": s})
	}
	b, _ := json.Marshal(map[string]any{"terraform": map[string]any{"states": src}})
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func attributeWith(t *testing.T, state, tel string, extra ...string) (map[string]attrib.Event, result) {
	t.Helper()
	r := sc(t, append([]string{"timeline", "attribute", "--state", state, "--telemetry", tel}, extra...)...)
	got := map[string]attrib.Event{}
	for _, l := range strings.Split(strings.TrimSpace(r.stdout), "\n") {
		var ev attrib.Event
		if l == "" {
			continue
		}
		if err := json.Unmarshal([]byte(l), &ev); err != nil {
			t.Fatal(err)
		}
		got[ev.SourceEventID] = ev
	}
	return got, r
}

// Board task T029's acceptance: a console change on a Terraform-managed
// bucket is ClickOps on code, with the code address; a CI change is not
// ClickOps and is planned in code; a change outside state is not in code.
func TestManagedInCodeFromState(t *testing.T) {
	dir := t.TempDir()
	state, tel := filepath.Join(dir, "s.jsonl"), filepath.Join(dir, "tel.jsonl")
	args := append([]string{"timeline", "ingest", "--state", state, "--telemetry", "off"}, fixtureInputs(t)...)
	args = append(args, "--in", "../attrib/testdata/context.jsonl", "--in", "testdata/console_managed_bucket.json")
	if r := sc(t, args...); r.code != 0 {
		t.Fatalf("ingest: %s", r.stderr)
	}
	// Without a config file nothing changes: every answer stays unknown.
	noCfg, r := attributeWith(t, state, "off")
	if r.code != 0 || noCfg["7f3c2a10-5b6d-4e8f-9a01-23456789abcd"].Attribution.ManagedInCode != attrib.Unknown {
		t.Fatalf("no config: %d %s %+v", r.code, r.stderr, noCfg["7f3c2a10-5b6d-4e8f-9a01-23456789abcd"].Attribution)
	}

	cfg := writeConfig(t, dir, seState)
	got, r := attributeWith(t, state, tel, "--config", cfg)
	if r.code != 0 {
		t.Fatalf("attribute: %s", r.stderr)
	}
	for id, want := range map[string]struct {
		clickops bool
		managed  attrib.Tri
		planned  attrib.Tri
		address  string
	}{
		"7f3c2a10-5b6d-4e8f-9a01-23456789abcd": {true, attrib.Yes, attrib.No, "aws_s3_bucket.assets"},                  // console, managed bucket
		"da758ae9-34f4-4f4b-a00a-4dfe23a6a97a": {true, attrib.Yes, attrib.No, "aws_security_group.sg_1"},               // console, managed security group
		"cc55de87-4db1-4dfc-b14d-24be747a7833": {false, attrib.Yes, attrib.Yes, "aws_ssm_parameter.app_feature_flags"}, // CI
		"143bb16d-6f35-41d1-98ef-e4a6cd5225e6": {false, attrib.No, attrib.No, ""},                                      // CLI, bucket not in state
	} {
		a := got[id].Attribution
		if a.ClickOps != want.clickops || a.ManagedInCode != want.managed || a.PlannedInCode != want.planned || a.CodeAddress != want.address {
			t.Errorf("%s: clickops %v managed %s planned %s address %q, want %+v", id, a.ClickOps, a.ManagedInCode, a.PlannedInCode, a.CodeAddress, want)
		}
	}
	if a := got["7f3c2a10-5b6d-4e8f-9a01-23456789abcd"].Attribution; !a.ClickOpsManaged() || !strings.Contains(strings.Join(a.Evidence, " "), "ClickOps on code") {
		t.Errorf("console change on a managed bucket: %+v", a)
	}

	var line struct {
		Attribution     map[string]map[string]uint64 `json:"attribution"`
		TerraformState  map[string]uint64            `json:"terraform_state"`
		TerraformStates []struct {
			Source  string `json:"source"`
			Serial  uint64 `json:"serial"`
			Lineage string `json:"lineage"`
		} `json:"terraform_states"`
	}
	b, err := os.ReadFile(tel)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &line); err != nil {
		t.Fatal(err)
	}
	ts := line.TerraformState
	if ts["states_read"] != 1 || ts["instances_indexed"] != 15 || ts["lookups"] == 0 || ts["hits"] == 0 || ts["misses"] == 0 ||
		len(line.TerraformStates) != 1 || line.TerraformStates[0].Serial != 1 || line.TerraformStates[0].Lineage == "" || line.TerraformStates[0].Source != seState {
		t.Errorf("telemetry: %s", b)
	}
	if line.Attribution["totals"]["clickops_on_code"] != 2 {
		t.Errorf("clickops_on_code = %d", line.Attribution["totals"]["clickops_on_code"])
	}

	// show reads the same index.
	s := sc(t, "timeline", "show", "--state", state, "--telemetry", "off", "--config", cfg, "--entity", "arn:aws:s3:::example-prod-assets", "-v")
	if s.code != 0 || !strings.Contains(s.stdout, "managed in code yes") {
		t.Errorf("show: %s %s", s.stdout, s.stderr)
	}

	// A config that names a missing file, or is malformed, fails the command.
	if _, r := attributeWith(t, state, "off", "--config", writeConfig(t, t.TempDir(), filepath.Join(dir, "missing.tfstate"))); r.code == 0 {
		t.Error("a missing state was accepted")
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"terraform":{"sates":[]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, r := attributeWith(t, state, "off", "--config", bad); r.code == 0 || !strings.Contains(r.stderr, "unknown field") {
		t.Errorf("a misspelt key was accepted: %s", r.stderr)
	}
	if _, r := attributeWith(t, state, "off", "--config", filepath.Join(dir, "absent.json")); r.code == 0 {
		t.Error("an explicit missing config was accepted")
	}
}

// Sensitive attributes are never stored or logged: with a state full of
// planted secrets configured, no output, log line or telemetry line of a
// run holds one.
func TestTerraformSecretsNeverLeak(t *testing.T) {
	raw, err := os.ReadFile(modulesState)
	if err != nil || !strings.Contains(string(raw), "PLANTED-SECRET") {
		t.Fatalf("fixture: %v", err)
	}
	dir := t.TempDir()
	state, tel, out := filepath.Join(dir, "s.jsonl"), filepath.Join(dir, "tel.jsonl"), filepath.Join(dir, "attr.jsonl")
	args := append([]string{"timeline", "ingest", "--state", state, "--telemetry", tel}, fixtureInputs(t)...)
	if r := sc(t, args...); r.code != 0 {
		t.Fatalf("ingest: %s", r.stderr)
	}
	cfg := writeConfig(t, dir, modulesState, seState)
	r := sc(t, "timeline", "attribute", "--state", state, "--telemetry", tel, "--config", cfg, "--out", out)
	if r.code != 0 {
		t.Fatalf("attribute: %s", r.stderr)
	}
	show := sc(t, "timeline", "show", "--state", state, "--telemetry", "-", "--config", cfg, "--entity", "arn:aws:s3:::example-prod-scratch", "-v", "--json")
	// A truncated state fails, and its error must not quote it either.
	broken := filepath.Join(dir, "broken.tfstate")
	if err := os.WriteFile(broken, raw[:len(raw)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	fail := sc(t, "timeline", "attribute", "--state", state, "--telemetry", tel, "--config", writeConfig(t, t.TempDir(), broken))
	if fail.code == 0 {
		t.Error("a truncated state was accepted")
	}
	telb, _ := os.ReadFile(tel)
	outb, _ := os.ReadFile(out)
	for name, s := range map[string]string{
		"stdout": r.stdout + show.stdout + fail.stdout, "stderr": r.stderr + show.stderr + fail.stderr,
		"telemetry": string(telb), "output": string(outb),
	} {
		if strings.Contains(s, "PLANTED-SECRET") || strings.Contains(s, "0c0ffee") {
			t.Errorf("%s holds a planted secret", name)
		}
	}
	if !strings.Contains(string(telb), `"sensitive_dropped":1`) {
		t.Errorf("telemetry should count the dropped sensitive id: %s", telb)
	}
}
