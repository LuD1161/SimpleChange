package cli

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/attrib"
)

const ssoMgmtDir = "../../fixtures/cloudtrail-sso-management"

// ssoSidecar is the expected attribution of one member-account write in
// fixtures/cloudtrail-sso-management.
type ssoSidecar struct {
	EventID string `json:"event_id"`
	Write   bool   `json:"write"`
	Actor   struct {
		Kind  string `json:"kind"`
		Value string `json:"value"`
	} `json:"actor"`
	Confidence string `json:"confidence"`
	ClickOps   bool   `json:"clickops"`
	Rule       string `json:"rule"`
	// SSOSignIn is the management-account call the session must join:
	// Federate or GetRoleCredentials.
	SSOSignIn string `json:"sso_sign_in"`
}

// attributeFiles ingests the files into a fresh state and returns the
// attribution of every event, by event id.
func attributeFiles(t *testing.T, files []string) map[string]attrib.Event {
	t.Helper()
	dir := t.TempDir()
	state := filepath.Join(dir, "s.jsonl")
	args := []string{"timeline", "ingest", "--state", state, "--telemetry", "off"}
	for _, f := range files {
		args = append(args, "--in", f)
	}
	if r := sc(t, args...); r.code != 0 {
		t.Fatalf("ingest: %s", r.stderr)
	}
	out := filepath.Join(dir, "attr.jsonl")
	if r := sc(t, "timeline", "attribute", "--state", state, "--telemetry", "off", "--out", out); r.code != 0 {
		t.Fatalf("attribute: %s", r.stderr)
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
	return got
}

// withoutSignInEvidence drops the sentence the management-account join adds.
func withoutSignInEvidence(a attrib.Result) attrib.Result {
	a.Evidence = slices.DeleteFunc(slices.Clone(a.Evidence), func(e string) bool { return strings.HasPrefix(e, "IAM Identity Center logged ") })
	return a
}

// TestSSOManagementTrail: with the management account's Identity Center
// records, a console session's writes to EC2 and S3 are ClickOps from
// Federate and a CLI session's are not (GetRoleCredentials). Without them,
// every result is what the record's own signals give, which is today's
// result; and a console write whose record carries no console signal is
// ClickOps only when Federate is there.
func TestSSOManagementTrail(t *testing.T) {
	all, err := filepath.Glob(filepath.Join(ssoMgmtDir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	var records, member []string
	sidecars := map[string]ssoSidecar{}
	for _, p := range all {
		if name, ok := strings.CutSuffix(filepath.Base(p), ".expected.json"); ok {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			var s ssoSidecar
			if err := json.Unmarshal(b, &s); err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			sidecars[name] = s
			continue
		}
		records = append(records, p)
		if !strings.HasPrefix(filepath.Base(p), "mgmt_") {
			member = append(member, p)
		}
	}
	if len(sidecars) != len(member) || len(records) == len(member) {
		t.Fatalf("%d sidecars for %d member records, %d records in all", len(sidecars), len(member), len(records))
	}

	// A console write to EC2 whose record lacks sessionCredentialFromConsole,
	// as a service that does not set it would log it.
	b, err := os.ReadFile(filepath.Join(ssoMgmtDir, "console_ec2_authorize_ingress.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	const silentID = "7e570000-0000-4000-8000-0000000002f1"
	delete(rec, "sessionCredentialFromConsole")
	rec["eventID"] = silentID
	silent := filepath.Join(t.TempDir(), "console_write_without_signal.json")
	if b, err = json.Marshal(rec); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(silent, b, 0o600); err != nil {
		t.Fatal(err)
	}

	with := attributeFiles(t, append(slices.Clone(records), silent))
	without := attributeFiles(t, append(slices.Clone(member), silent))
	for name, s := range sidecars {
		ev, ok := with[s.EventID]
		if !ok || ev.Write != s.Write {
			t.Errorf("%s: attributed %v, write %v; want write %v", name, ok, ev.Write, s.Write)
			continue
		}
		a := ev.Attribution
		if string(a.ActorKind) != s.Actor.Kind || a.ActorID != s.Actor.Value || string(a.Confidence) != s.Confidence || a.Rule != s.Rule {
			t.Errorf("%s: %s %s %s %s, want %s %s %s %s", name, a.ActorKind, a.ActorID, a.Confidence, a.Rule, s.Actor.Kind, s.Actor.Value, s.Confidence, s.Rule)
		}
		if a.ClickOps != s.ClickOps {
			t.Errorf("%s: clickops %v, want %v", name, a.ClickOps, s.ClickOps)
		}
		joined := 0
		for _, e := range a.Evidence {
			if strings.HasPrefix(e, "IAM Identity Center logged "+s.SSOSignIn+",") {
				joined++
			}
		}
		if joined != 1 {
			t.Errorf("%s: not joined to %s: %v", name, s.SSOSignIn, a.Evidence)
		}
		// Without the management account's records the result is the one
		// the record's own signals give.
		if got, want := without[s.EventID].Attribution, withoutSignInEvidence(a); !jsonEqual(t, got, want) {
			t.Errorf("%s: without the management trail\n got %+v\nwant %+v", name, got, want)
		}
	}

	if a := with[silentID].Attribution; !a.ClickOps || a.Path != attrib.PathConsole || a.ClickOpsConfidence != attrib.High {
		t.Errorf("a console write with no console flag, joined to Federate: clickops %v (%s), path %s", a.ClickOps, a.ClickOpsConfidence, a.Path)
	}
	// Without the management trail, the browser user agent of the
	// Identity Center session is the only sign left: still ClickOps, at
	// medium confidence.
	if a := without[silentID].Attribution; !a.ClickOps || a.Path != attrib.PathConsole || a.ClickOpsConfidence != attrib.Medium {
		t.Errorf("the same write without the management trail: clickops %v (%s), path %s", a.ClickOps, a.ClickOpsConfidence, a.Path)
	}
}

func jsonEqual(t *testing.T, a, b any) bool {
	t.Helper()
	ja, err1 := json.Marshal(a)
	jb, err2 := json.Marshal(b)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	return string(ja) == string(jb)
}
