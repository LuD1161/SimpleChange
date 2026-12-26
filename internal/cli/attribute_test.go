package cli

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/attrib"
)

func TestAttribute(t *testing.T) {
	dir := t.TempDir()
	state, tel := filepath.Join(dir, "s.jsonl"), filepath.Join(dir, "tel.jsonl")
	args := append([]string{"timeline", "ingest", "--state", state, "--telemetry", tel}, fixtureInputs(t)...)
	args = append(args, "--in", "../attrib/testdata/context.jsonl")
	if r := sc(t, args...); r.code != 0 {
		t.Fatalf("ingest: %s", r.stderr)
	}
	owners := filepath.Join(dir, "owners.json")
	if err := os.WriteFile(owners, []byte(`{"arn:aws:iam::111111111111:user/deploy-legacy":"priya.sharma@example.com"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out", "attr.jsonl")
	r := sc(t, "timeline", "attribute", "--state", state, "--telemetry", tel, "--platform-role", "arn:aws:iam::111111111111:role/remediation-bot", "--owners", owners, "--out", out)
	if r.code != 0 || !strings.Contains(r.stderr, "attributed 16 events: 2 unattributed, 2 ClickOps") {
		t.Fatalf("attribute: %d %s", r.code, r.stderr)
	}
	f, err := os.Open(out)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	got := map[string]attrib.Event{}
	scan := bufio.NewScanner(f)
	scan.Buffer(nil, 1<<20)
	for scan.Scan() {
		var ev attrib.Event
		if err := json.Unmarshal(scan.Bytes(), &ev); err != nil {
			t.Fatal(err)
		}
		got[ev.SourceEventID] = ev
	}
	for name, want := range map[string]string{
		"terraform_ci_role_write":                 "repo high github_oidc",
		"role_chaining_write":                     "person medium role_chain",
		"iam_user_key_create_user":                "person low iam_user_owner_tag",
		"platform_remediation":                    "platform high platform_role",
		"iam_user_key_put_parameter_unattributed": "unknown none unattributed",
	} {
		b, err := os.ReadFile(filepath.Join("../../fixtures/cloudtrail", name+".expected.json"))
		if err != nil {
			t.Fatal(err)
		}
		var sidecar struct {
			EventID  string `json:"event_id"`
			Platform bool   `json:"actor_is_platform"`
		}
		if err := json.Unmarshal(b, &sidecar); err != nil {
			t.Fatal(err)
		}
		a := got[sidecar.EventID].Attribution
		if s := strings.Join([]string{string(a.ActorKind), string(a.Confidence), a.Rule}, " "); s != want {
			t.Errorf("%s: %s, want %s", name, s, want)
		}
		if a.ActorIsPlatform != sidecar.Platform {
			t.Errorf("%s: actor_is_platform %v, the fixture says %v", name, a.ActorIsPlatform, sidecar.Platform)
		}
	}
	// ClickOps is any console write, whether or not code manages the
	// resource, so it depends on the record alone: every write's sidecar
	// must agree with the engine.
	sidecars, err := filepath.Glob("../../fixtures/cloudtrail/*.expected.json")
	if err != nil || len(sidecars) == 0 {
		t.Fatalf("sidecars: %v", err)
	}
	for _, p := range sidecars {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var s struct {
			EventID  string `json:"event_id"`
			Write    bool   `json:"write"`
			ClickOps bool   `json:"clickops"`
		}
		if err := json.Unmarshal(b, &s); err != nil {
			t.Fatal(err)
		}
		if !s.Write {
			continue
		}
		ev, ok := got[s.EventID]
		if !ok {
			t.Errorf("%s: write %s not attributed", filepath.Base(p), s.EventID)
		} else if ev.Attribution.ClickOps != s.ClickOps {
			t.Errorf("%s: clickops %v, the fixture says %v", filepath.Base(p), ev.Attribution.ClickOps, s.ClickOps)
		}
	}
	b, _ := os.ReadFile(tel)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	var last struct {
		Run struct {
			PeakRSSBytes uint64 `json:"peak_rss_bytes"`
		} `json:"run"`
		Attribution map[string]map[string]uint64 `json:"attribution"`
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil {
		t.Fatal(err)
	}
	if last.Attribution["totals"]["events"] != 16 || last.Attribution["rule"]["sso_session"] != 5 || last.Attribution["unattributed_reason"]["iam_user_no_owner"] != 1 {
		t.Errorf("attribution telemetry %v", last.Attribution)
	}
	if tot := last.Attribution["totals"]; tot["session_lookups"] == 0 || tot["session_lookup_rows"] == 0 || len(last.Attribution["session_lookup_latency_us_histogram"]) == 0 {
		t.Errorf("session lookup telemetry %v", last.Attribution)
	}
	if runtime.GOOS == "linux" && last.Run.PeakRSSBytes == 0 {
		t.Error("run.peak_rss_bytes not written")
	}

	// Verbose show prints the evidence; JSON carries the results.
	v := sc(t, "timeline", "show", "--state", state, "--telemetry", "off", "--entity", "arn:aws:lambda:us-west-2:111111111111:function:thumbnailer", "--all", "-v")
	if v.code != 0 || !strings.Contains(v.stdout, "via: arn:aws:iam::111111111111:role/ops-entry-role -> arn:aws:iam::111111111111:role/ops-deploy-role") {
		t.Errorf("show -v: %s %s", v.stdout, v.stderr)
	}
	j := sc(t, "timeline", "show", "--state", state, "--telemetry", "off", "--entity", "arn:aws:lambda:us-west-2:111111111111:function:thumbnailer", "--json")
	if j.code != 0 || !strings.Contains(j.stdout, `"attribution": {`) {
		t.Errorf("show --json: %s", j.stdout)
	}

	// Errors: a bad owners file, a state that does not load, an output that cannot be written.
	if r := sc(t, "timeline", "attribute", "--state", state, "--telemetry", "off", "--owners", filepath.Join(dir, "missing.json")); r.code == 0 {
		t.Error("missing owners file accepted")
	}
	if err := os.WriteFile(owners, []byte(`[`), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "timeline", "show", "--state", state, "--telemetry", "off", "--entity", "arn:aws:s3:::example-prod-scratch", "--owners", owners); r.code == 0 {
		t.Error("bad owners file accepted")
	}
	bad := filepath.Join(dir, "bad.jsonl")
	if err := os.WriteFile(bad, []byte("not json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if r := sc(t, "timeline", "attribute", "--db", "jsonl", "--state", bad, "--telemetry", "off"); r.code == 0 {
		t.Error("bad state accepted")
	}
	if r := sc(t, "timeline", "attribute", "--state", state, "--telemetry", "off", "--out", filepath.Join(owners, "x")); r.code == 0 {
		t.Error("unwritable output accepted")
	}
	if r := sc(t, "timeline", "attribute", "--state", state, "--telemetry", "off"); r.code != 0 || strings.Count(r.stdout, "\n") != 16 {
		t.Errorf("stdout: %d lines", strings.Count(r.stdout, "\n"))
	}
}
