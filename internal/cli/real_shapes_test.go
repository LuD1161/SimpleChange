package cli

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/LuD1161/SimpleChange/internal/attrib"
)

// realIDs are the GitHub owner and repo ids the immutable subject in the
// fixtures carries; the engine strips them from the repo name and keeps
// them as owner_id and repo_id.
var realIDs = map[string][2]string{
	"gha_oidc_immutable_put_bucket_tagging": {"10000001", "20000001"},
}

type realSidecar struct {
	EventID string `json:"event_id"`
	Write   bool   `json:"write"`
	Actor   struct {
		Kind  string  `json:"kind"`
		Value *string `json:"value"`
	} `json:"actor"`
	Confidence string `json:"confidence"`
	ClickOps   bool   `json:"clickops"`
	// Rule is the attribution rule the write must hit; empty means
	// github_oidc, the rule the first real captures exercise.
	Rule string `json:"rule"`
	// KnownGap names a case SimpleChange does not handle yet. The sidecar
	// keeps the true answer; the test logs the gap instead of failing, so
	// the record stays in the corpus until the fix lands.
	KnownGap string `json:"known_gap"`
}

// TestRealShapes runs ingest and attribute over records whose shape was
// captured from a real AWS account (synthesized values) and compares the
// result with each sidecar. It checks that the GitHub OIDC session join
// works on the real record layout: the write's userIdentity.accessKeyId
// matches the assume call's responseElements.credentials.accessKeyId.
func TestRealShapes(t *testing.T) {
	paths, err := filepath.Glob("../../fixtures/cloudtrail-real/*.json")
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(paths)
	dir := t.TempDir()
	state := filepath.Join(dir, "s.jsonl")
	args := []string{"timeline", "ingest", "--state", state, "--telemetry", "off"}
	sidecars := map[string]realSidecar{}
	for _, p := range paths {
		if name, ok := strings.CutSuffix(filepath.Base(p), ".expected.json"); ok {
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			var s realSidecar
			if err := json.Unmarshal(b, &s); err != nil {
				t.Fatalf("%s: %v", p, err)
			}
			sidecars[name] = s
			continue
		}
		if _, err := os.Stat(strings.TrimSuffix(p, ".json") + ".expected.json"); err != nil {
			t.Errorf("%s has no sidecar", p)
		}
		args = append(args, "--in", p)
	}
	if len(sidecars) == 0 {
		t.Fatal("no fixtures in fixtures/cloudtrail-real")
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

	for name, s := range sidecars {
		ev, ok := got[s.EventID]
		if s.KnownGap != "" {
			t.Logf("%s: known gap (attributed %v, want write %v): %s", name, ok, s.Write, s.KnownGap)
			continue
		}
		if ok != s.Write {
			t.Errorf("%s: attributed %v, but the sidecar says write %v", name, ok, s.Write)
			continue
		}
		if !ok {
			continue
		}
		a := ev.Attribution
		rule := s.Rule
		if rule == "" {
			rule = "github_oidc"
		}
		if string(a.ActorKind) != s.Actor.Kind || string(a.Confidence) != s.Confidence || a.Rule != rule {
			t.Errorf("%s: %s %s %s, want %s %s %s", name, a.ActorKind, a.Confidence, a.Rule, s.Actor.Kind, s.Confidence, rule)
		}
		if a.ClickOps != s.ClickOps {
			t.Errorf("%s: clickops %v, want %v", name, a.ClickOps, s.ClickOps)
		}
		if rule != "github_oidc" {
			if a.ActorID != *s.Actor.Value {
				t.Errorf("%s: actor id %q, want %q", name, a.ActorID, *s.Actor.Value)
			}
			continue
		}
		joined := false
		for _, e := range a.Evidence {
			joined = joined || strings.Contains(e, "was issued by AssumeRoleWithWebIdentity")
		}
		if !joined {
			t.Errorf("%s: the write was not joined to its AssumeRoleWithWebIdentity session: %v", name, a.Evidence)
		}
		repo, ref, _ := strings.Cut(*s.Actor.Value, "@")
		if a.Ref != ref {
			t.Errorf("%s: ref %q, want %q", name, a.Ref, ref)
		}
		if a.ActorID != repo {
			t.Errorf("%s: actor id %q, want %q", name, a.ActorID, repo)
		}
		if ids, ok := realIDs[name]; ok && (a.OwnerID != ids[0] || a.RepoID != ids[1]) {
			t.Errorf("%s: owner id %q, repo id %q, want %v", name, a.OwnerID, a.RepoID, ids)
		}
	}
}
